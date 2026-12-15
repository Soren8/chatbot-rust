package com.chatbot.app.audio;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongConsumer;

/**
 * Native TTS session generations: a worker, download or event from an older
 * session (stop/restart or WebView reload) is recognised as stale, and an
 * idle stop never emits 'ended'.
 */
public final class TtsPlaybackSession {
    private final AtomicBoolean active = new AtomicBoolean(false);
    private final AtomicBoolean stopRequested = new AtomicBoolean(false);
    private final AtomicLong generation = new AtomicLong(0);

    /** Marks a new session active and returns its generation. */
    public long begin() {
        stopRequested.set(false);
        active.set(true);
        return generation.incrementAndGet();
    }

    public long generation() {
        return generation.get();
    }

    public boolean isActive() {
        return active.get();
    }

    public boolean isStopRequested() {
        return stopRequested.get();
    }

    public boolean isCurrent(long candidate) {
        return candidate == generation.get() && active.get() && !stopRequested.get();
    }

    /** First stop step: deactivates and returns whether a session was actually active. */
    public boolean beginStop() {
        boolean wasActive = active.getAndSet(false);
        stopRequested.set(true);
        return wasActive;
    }

    /**
     * Last stop step. 'ended' carries the ending session's generation (the
     * JS listener discards any other) and is sent only when a session was
     * active: event dispatch is async, so a stale 'ended' from an idle stop
     * would land on the listener of a session begun right after it.
     * Advances the generation afterwards so the old worker goes stale.
     */
    public void finishStop(boolean notifyStopped, boolean wasActive, LongConsumer ended) {
        if (notifyStopped && wasActive) {
            ended.accept(generation.get());
        }
        generation.incrementAndGet();
    }
}
