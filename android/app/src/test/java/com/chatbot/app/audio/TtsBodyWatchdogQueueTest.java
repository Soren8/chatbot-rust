package com.chatbot.app.audio;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayInputStream;
import java.lang.reflect.Field;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import org.junit.Test;

/** Cancelled per-read watchdogs must not pile up in the scheduler queue for the timeout window. */
public final class TtsBodyWatchdogQueueTest {
    @Test
    public void ttsBodyWatchdogQueueStaysBoundedAcrossReads() throws Exception {
        int reads = 5000;
        byte[] body = new byte[reads];
        for (int i = 0; i < reads; i++) body[i] = (byte) i;
        int[] disconnects = {0};
        try (TtsBodyInputStream in = new TtsBodyInputStream(
                new ByteArrayInputStream(body), 15_000, () -> disconnects[0]++)) {
            ScheduledThreadPoolExecutor watchdog = watchdogOf(in);
            for (int i = 0; i < reads; i++) {
                assertEquals("byte " + i + " mismatch", body[i] & 0xff, in.read());
            }
            assertEquals("expected EOF", -1, in.read());
            int queued = watchdog.getQueue().size();
            assertTrue("watchdog queue grew with reads: " + queued + " after " + reads + " reads", queued <= 1);
        }
        assertEquals("fast reads must not disconnect", 0, disconnects[0]);
    }

    private static ScheduledThreadPoolExecutor watchdogOf(TtsBodyInputStream in) throws Exception {
        for (Field field : TtsBodyInputStream.class.getDeclaredFields()) {
            field.setAccessible(true);
            Object value = field.get(in);
            if (value instanceof ScheduledThreadPoolExecutor) return (ScheduledThreadPoolExecutor) value;
        }
        throw new AssertionError("TtsBodyInputStream must own a scheduled watchdog executor");
    }
}
