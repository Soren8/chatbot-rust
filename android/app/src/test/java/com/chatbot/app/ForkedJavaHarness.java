package com.chatbot.app;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/**
 * Compiles shipped sources with JVM framework doubles using the test JDK's
 * {@code javac} and runs a harness {@code main} in a child JVM (no android.jar,
 * no app classpath). Unit tests compile against android.jar, so the compiler
 * API is reached as a process rather than through {@code javax.tools}.
 */
final class ForkedJavaHarness {
    private ForkedJavaHarness() {}

    /**
     * @param mainClass binary name of the harness class with {@code main}
     * @param jvmArgs extra child-JVM options such as {@code --add-opens}
     * @param generated generated sources keyed by file name
     * @param repoSources repository-relative source files to compile alongside
     */
    static void run(String mainClass, List<String> jvmArgs, Map<String, String> generated,
            String... repoSources) {
        Path dir;
        try {
            dir = Files.createTempDirectory("forked-java");
        } catch (IOException e) {
            throw new AssertionError("temp dir", e);
        }
        try {
            Path classes = Files.createDirectories(dir.resolve("classes"));
            List<String> javac = new ArrayList<>();
            javac.add(tool("javac"));
            javac.add("-encoding");
            javac.add("UTF-8");
            javac.add("-proc:none");
            javac.add("-nowarn");
            javac.add("-d");
            javac.add(classes.toString());
            for (Map.Entry<String, String> entry : generated.entrySet()) {
                javac.add(write(dir.resolve("generated").resolve(entry.getKey()), entry.getValue()));
            }
            for (int i = 0; i < repoSources.length; i++) {
                String name = new File(repoSources[i]).getName();
                javac.add(write(dir.resolve("repo" + i).resolve(name), SourceFiles.read(repoSources[i])));
            }
            exec(mainClass + " compile", javac);

            List<String> java = new ArrayList<>();
            java.add(tool("java"));
            java.addAll(jvmArgs);
            java.add("-cp");
            java.add(classes.toString());
            java.add(mainClass);
            exec(mainClass, java);
        } catch (IOException e) {
            throw new AssertionError(mainClass + " setup", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError(mainClass + " interrupted", e);
        } finally {
            delete(dir);
        }
    }

    private static String tool(String name) {
        File bin = new File(new File(System.getProperty("java.home")), "bin");
        File exe = new File(bin, name);
        if (!exe.canExecute()) {
            throw new AssertionError("unit tests must run on a JDK with " + name + ": " + exe);
        }
        return exe.getPath();
    }

    private static String write(Path path, String content) throws IOException {
        Files.createDirectories(path.getParent());
        return Files.write(path, content.getBytes(StandardCharsets.UTF_8)).toString();
    }

    private static void exec(String label, List<String> command) throws IOException, InterruptedException {
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        Thread reader = new Thread(() -> {
            try {
                captured.write(readAll(process.getInputStream()).getBytes(StandardCharsets.UTF_8));
            } catch (IOException ignored) {
            }
        }, label + "-output");
        reader.start();
        if (!process.waitFor(120, java.util.concurrent.TimeUnit.SECONDS)) {
            process.destroyForcibly();
            reader.join(5000);
            throw new AssertionError(label + " timed out after 120 s:\n"
                    + new String(captured.toByteArray(), StandardCharsets.UTF_8));
        }
        reader.join();
        int exit = process.exitValue();
        if (exit != 0) {
            throw new AssertionError(label + " exited " + exit + ":\n"
                    + new String(captured.toByteArray(), StandardCharsets.UTF_8));
        }
    }

    private static String readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        for (int n; (n = in.read(buf)) != -1; ) {
            out.write(buf, 0, n);
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    private static void delete(Path dir) {
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException ignored) {
        }
    }
}
