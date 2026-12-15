package com.chatbot.app.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class PendingSignInTest {
    private static final class MemoryStore implements PendingSignIn.Store {
        long since;
        int clears;

        @Override
        public long since() {
            return since;
        }

        @Override
        public void save(long value) {
            since = value;
        }

        @Override
        public void clear() {
            since = 0;
            clears++;
        }
    }

    private final MemoryStore store = new MemoryStore();
    private long now = 1_000_000;
    private final PendingSignIn pending = new PendingSignIn(store, () -> now);

    @Test
    public void markRecordsCurrentTime() {
        pending.mark();
        assertEquals(1_000_000, store.since);
    }

    @Test
    public void freshMarkIsConsumedExactlyOnce() {
        pending.mark();
        now += 10 * 60 * 1000;
        assertTrue("valid at the ten-minute boundary", pending.consume());
        assertEquals(0, store.since);
        assertFalse("single use", pending.consume());
    }

    @Test
    public void expiredMarkIsRejectedAndCleared() {
        pending.mark();
        now += 10 * 60 * 1000 + 1;
        assertFalse(pending.consume());
        assertEquals(0, store.since);
    }

    @Test
    public void absentOrFutureMarkIsRejected() {
        assertFalse(pending.consume());
        store.since = now + 5;
        assertFalse("clock moved backwards", pending.consume());
        assertEquals(0, store.since);
    }

    @Test
    public void clearDropsPendingSignIn() {
        pending.mark();
        pending.clear();
        assertFalse(pending.consume());
    }
}
