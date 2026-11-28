package com.chatbot.app;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Ownership of the one native capture session: the recorder, its worker and
 * a generation that marks PCM, read errors and VAD failures from a replaced
 * session as stale.
 */
public final class MicCaptureOwner {
    static final long JOIN_MS = 500;

    public interface Recorder {
        boolean isInitialized();

        /** Ends recording, which also interrupts a blocking read. */
        void stop();

        void release();
    }

    public interface Worker {
        void join(long millis) throws InterruptedException;
    }

    private volatile Recorder recorder;
    private volatile boolean recording;
    private volatile Worker worker;
    private final AtomicLong generation = new AtomicLong(0);

    public boolean isRecording() {
        return recording;
    }

    /**
     * A Capacitor reload leaves the plugin recording after its JS is gone:
     * stop that capture so the new caller takes a fresh session instead of
     * being rejected. Returns whether a capture was stopped.
     */
    public boolean stopIfRecording() {
        if (!recording) {
            return false;
        }
        stop();
        return true;
    }

    public void adopt(Recorder next) {
        recorder = next;
    }

    /** Drops the recorder reference after the caller released a recorder that never started. */
    public void clearRecorder() {
        recorder = null;
    }

    /** Generation for the session about to start; earlier generations go stale. */
    public long nextGeneration() {
        return generation.incrementAndGet();
    }

    public void markRecording(Worker captureWorker) {
        recording = true;
        worker = captureWorker;
    }

    /** The capture loop of {@code candidate} keeps reading only while it is the live recorder. */
    public boolean owns(Recorder candidate) {
        return recording && recorder == candidate;
    }

    /** PCM and VAD events are delivered only for the live recording generation. */
    public boolean accepts(long candidateGeneration) {
        return recording && candidateGeneration == generation.get();
    }

    /** Stops only when the failure came from the current session. */
    public boolean stopIfCurrent(long candidateGeneration) {
        if (candidateGeneration != generation.get()) {
            return false;
        }
        stop();
        return true;
    }

    /**
     * Stops the recorder before joining the worker so a blocked read cannot
     * outlive a restart, then releases the recorder only if it is still the
     * owned one.
     */
    public void stop() {
        generation.incrementAndGet();
        recording = false;
        Recorder current = recorder;
        if (current != null) {
            try {
                if (current.isInitialized()) {
                    current.stop();
                }
            } catch (Exception ignored) {
            }
        }
        Worker running = worker;
        if (running != null) {
            try {
                running.join(JOIN_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            if (worker == running) {
                worker = null;
            }
        }
        if (current != null && recorder == current) {
            try {
                current.release();
            } catch (Exception ignored) {
            }
            recorder = null;
        }
    }
}
