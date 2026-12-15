package com.chatbot.app.util;

import static org.junit.Assert.assertEquals;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.Test;

public final class ClientLogBufferTest {
    private static List<String> messages(List<ClientLogBuffer.Entry> entries) {
        List<String> out = new ArrayList<>();
        for (ClientLogBuffer.Entry e : entries) out.add(e.message);
        return out;
    }

    @Test
    public void keepsTheNewestLinesOldestFirst() {
        ClientLogBuffer buffer = new ClientLogBuffer(3);
        for (int i = 1; i <= 5; i++) buffer.append(i, "VOICE", "m" + i);
        List<ClientLogBuffer.Entry> lines = buffer.snapshot();
        assertEquals(List.of("m3", "m4", "m5"), messages(lines));
        assertEquals(3L, lines.get(0).timeMillis);
        assertEquals("VOICE", lines.get(0).level);
    }

    @Test
    public void snapshotIsACopy() {
        ClientLogBuffer buffer = new ClientLogBuffer(2);
        buffer.append(1, "ERROR", "a");
        List<ClientLogBuffer.Entry> before = buffer.snapshot();
        buffer.append(2, "ERROR", "b");
        buffer.append(3, "ERROR", "c");
        assertEquals(List.of("a"), messages(before));
        before.clear();
        assertEquals(List.of("b", "c"), messages(buffer.snapshot()));
    }

    @Test
    public void clearEmptiesAndNullsBecomeEmptyStrings() {
        ClientLogBuffer buffer = new ClientLogBuffer(2);
        buffer.append(1, null, null);
        assertEquals("", buffer.snapshot().get(0).level);
        assertEquals("", buffer.snapshot().get(0).message);
        buffer.clear();
        assertEquals(0, buffer.snapshot().size());
        buffer.append(2, "VOICE", "after");
        assertEquals(List.of("after"), messages(buffer.snapshot()));
    }

    @Test
    public void concurrentAppendsAndSnapshotsDoNotThrow() throws Exception {
        ClientLogBuffer buffer = new ClientLogBuffer(300);
        int threads = 4;
        int perThread = 5000;
        CountDownLatch start = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        List<Thread> workers = new ArrayList<>();
        for (int t = 0; t < threads; t++) {
            final int id = t;
            Thread worker = new Thread(() -> {
                try {
                    start.await();
                    for (int i = 0; i < perThread; i++) {
                        buffer.append(i, "VOICE", id + ":" + i);
                        if (i % 50 == 0) buffer.snapshot();
                    }
                } catch (Throwable e) {
                    failure.compareAndSet(null, e);
                }
            });
            workers.add(worker);
            worker.start();
        }
        start.countDown();
        for (Thread worker : workers) worker.join();
        if (failure.get() != null) throw new AssertionError(failure.get());
        assertEquals(300, buffer.snapshot().size());
    }
}
