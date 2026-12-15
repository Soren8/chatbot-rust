package com.chatbot.app.util;

import java.util.function.LongSupplier;

/**
 * Single-use "sign-in pending" marker for the identity-aware proxy sign-in:
 * set when the provider page opens in the system browser, consumed by the
 * returning callback, and only honoured within {@link #TTL_MS}.
 *
 * <p>Pure Java (no Android imports); see {@code PendingSignInTest}.
 */
public final class PendingSignIn {
    public static final long TTL_MS = 10 * 60 * 1000;

    /** Persisted wall-clock mark; 0 when absent. */
    public interface Store {
        long since();

        void save(long since);

        void clear();
    }

    private final Store store;
    private final LongSupplier clock;

    public PendingSignIn(Store store, LongSupplier clock) {
        this.store = store;
        this.clock = clock;
    }

    public void mark() {
        store.save(clock.getAsLong());
    }

    /** Clears the marker and reports whether a fresh sign-in was pending. */
    public boolean consume() {
        long since = store.since();
        store.clear();
        long age = clock.getAsLong() - since;
        return since > 0 && age >= 0 && age <= TTL_MS;
    }

    public void clear() {
        store.clear();
    }
}
