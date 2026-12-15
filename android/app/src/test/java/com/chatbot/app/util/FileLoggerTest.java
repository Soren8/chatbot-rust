package com.chatbot.app.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

/** FileLogger never throws into callers, and its on-disk log stays bounded. */
public class FileLoggerTest {
    private static final Pattern LINE = Pattern.compile(
            "\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2}\\.\\d{3} \\[[^\\]]+\\] .*");

    private File root;

    @Before
    public void setUp() throws IOException {
        root = Files.createTempDirectory("file_logger").toFile();
    }

    @After
    public void tearDown() throws IOException {
        FileLogger.useDirectory(null);
        try (Stream<java.nio.file.Path> walk = Files.walk(root.toPath())) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        }
    }

    private static String lastLine() {
        List<String> lines = FileLogger.snapshotLines();
        return lines.get(lines.size() - 1);
    }

    private File activeLog() {
        return new File(new File(root, "logs"), "chatbot_auto.log");
    }

    @Test
    public void logWithoutFileKeepsTheLineInRecentHistory() {
        FileLogger.useDirectory(null);
        FileLogger.log("TestTag", "before init");
        assertTrue(lastLine(), lastLine().endsWith("[TestTag] before init"));
        assertEquals("no file may appear without a configured directory", 0, root.list().length);
    }

    @Test
    public void logThrowableWithoutFileRecordsTheFailure() {
        FileLogger.useDirectory(null);
        FileLogger.log("TestTag", "error occurred", new RuntimeException("test failure"));
        assertTrue(lastLine(), lastLine().contains("[TestTag] error occurred | ")
                && lastLine().contains("test failure"));
    }

    @Test
    public void initWithNullContextKeepsTheCurrentLogFile() throws IOException {
        FileLogger.useDirectory(root);
        FileLogger.init(null);
        FileLogger.log("TestTag", "after null init");
        List<String> lines = Files.readAllLines(activeLog().toPath(), StandardCharsets.UTF_8);
        assertTrue("init header must be written", lines.get(0).endsWith("[FileLogger] === Logger initialized ==="));
        assertTrue(lines.toString(), lines.get(lines.size() - 1).endsWith("[TestTag] after null init"));
    }

    @Test
    public void logRollsAtCapAndKeepsTimestampsUnderConcurrency() throws Exception {
        FileLogger.useDirectory(root);
        String payload = "x".repeat(200);
        int threads = 4;
        int perThread = 6000;
        Thread[] workers = new Thread[threads];
        for (int t = 0; t < threads; t++) {
            int id = t;
            workers[t] = new Thread(() -> {
                for (int i = 0; i < perThread; i++) FileLogger.log("T" + id, i + " " + payload);
            });
            workers[t].start();
        }
        for (Thread worker : workers) worker.join();
        FileLogger.log("Final", "last line");

        File[] files = new File(root, "logs").listFiles();
        long onDisk = 0;
        for (File f : files) onDisk += f.length();
        long written = (long) threads * perThread * 230;
        assertEquals("one active log plus one backup", 2, files.length);
        assertTrue("log directory must stay near 2x the 1 MiB cap: " + onDisk + " of ~" + written,
                onDisk <= 2L * 1024 * 1024 + 4096 && written > 2 * onDisk);

        List<String> active = Files.readAllLines(activeLog().toPath(), StandardCharsets.UTF_8);
        assertTrue("newest line must be in the active file",
                active.get(active.size() - 1).endsWith("[Final] last line"));
        for (File f : files) {
            for (String line : Files.readAllLines(f.toPath(), StandardCharsets.UTF_8)) {
                assertTrue("malformed line in " + f.getName() + ": " + line, LINE.matcher(line).matches());
            }
        }
        List<String> ring = FileLogger.snapshotLines();
        assertEquals("ring keeps the most recent 150 lines", 150, ring.size());
        assertTrue(ring.get(149).endsWith("[Final] last line"));
    }
}
