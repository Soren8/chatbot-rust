package com.chatbot.app.audio;

import android.media.AudioAttributes;

import java.io.IOException;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

/**
 * Owns the native TTS player and its audio focus: one track per usage and
 * sample rate, focus (re)acquired once per new track with the same usage as
 * the player, never per sentence. Never writes a stream volume.
 *
 * @param <T> platform track
 * @param <F> held focus request
 */
public final class TtsTrackController<T, F> {
    public interface Platform<T, F> {
        /** False when no audio manager is reachable; focus is then left untouched. */
        boolean focusAvailable();

        F requestFocus(int usage);

        void abandonFocus(F focus);

        int minBufferBytes(int sampleRate);

        T create(int usage, boolean legacyMusicStream, int sampleRate, int bufferBytes);

        boolean hasHeadsetOrBluetooth();

        /** Routes the track to the built-in speaker when the platform supports it. */
        void preferBuiltInSpeaker(T track);

        boolean isPlaying(T track);

        void play(T track);

        /** Silences output at once, keeping buffered audio for the next {@link #play}. */
        void pause(T track);

        void setFullVolume(T track);

        void stop(T track);

        void release(T track);
    }

    public interface CreatedListener<T> {
        void onCreated(T track);
    }

    /** One blocking track write; returns bytes accepted, or a negative error code. */
    public interface Writer<T> {
        int write(T track, byte[] pcm, int offset, int length);
    }

    private final Platform<T, F> platform;
    private volatile T track;
    private volatile int trackSampleRate;
    private volatile int trackUsage = AudioAttributes.USAGE_MEDIA;
    private volatile int focusUsage = -1;
    private F focus;
    private boolean paused;
    private long pauses;

    public TtsTrackController(Platform<T, F> platform, int defaultSampleRate) {
        this.platform = platform;
        this.trackSampleRate = defaultSampleRate;
    }

    public T current() {
        return track;
    }

    public int sampleRate() {
        return trackSampleRate;
    }

    /**
     * Returns a playing track for this rate and route. Reuses the live track
     * on identical usage and rate; otherwise refreshes focus once, replaces
     * the track and reports the new one to {@code created}. While paused the
     * track is returned without starting it, so writes buffer until resume.
     */
    public synchronized T ensurePlaying(int sampleRate, boolean inCommunication, CreatedListener<T> created) {
        int desiredUsage = TtsAudioPolicy.playbackUsage(inCommunication);
        T existing = track;
        if (!TtsAudioPolicy.shouldRecreateTrack(existing != null,
                trackUsage, trackSampleRate, desiredUsage, sampleRate)) {
            if (!paused && !platform.isPlaying(existing)) {
                platform.play(existing);
            }
            return existing;
        }
        requestFocus(desiredUsage);
        if (existing != null) {
            try {
                platform.stop(existing);
            } catch (Exception ignored) {
            }
            platform.release(existing);
            track = null;
        }
        trackSampleRate = sampleRate;
        trackUsage = desiredUsage;
        T next = platform.create(desiredUsage,
                TtsAudioPolicy.useLegacyMusicStream(inCommunication),
                sampleRate,
                TtsAudioPolicy.trackBufferBytes(platform.minBufferBytes(sampleRate)));
        if (TtsAudioPolicy.preferBuiltInSpeaker(inCommunication, platform.hasHeadsetOrBluetooth())) {
            platform.preferBuiltInSpeaker(next);
        }
        platform.setFullVolume(next);
        track = next;
        if (!paused) {
            platform.play(next);
        }
        created.onCreated(next);
        return next;
    }

    private void requestFocus(int desiredUsage) {
        if (!platform.focusAvailable()) {
            return;
        }
        if (!TtsAudioPolicy.shouldRefreshFocus(focus != null, focusUsage, desiredUsage)) {
            return;
        }
        if (focus != null) {
            try {
                platform.abandonFocus(focus);
            } catch (Exception ignored) {
            }
            focus = null;
        }
        focus = platform.requestFocus(desiredUsage);
        focusUsage = desiredUsage;
    }

    /** Ends the session's playback: clears any pause, stops and releases the live track, then forgets it. */
    public void releaseTrack() {
        synchronized (this) {
            paused = false;
            notifyAll();
        }
        T existing = track;
        if (existing == null) {
            return;
        }
        try {
            platform.stop(existing);
        } catch (Exception ignored) {
        }
        try {
            platform.release(existing);
        } catch (Exception ignored) {
        }
        track = null;
    }

    /** Forgets the live track first so writers see it gone, then stops and releases it. */
    public void detachTrack() {
        T existing = track;
        track = null;
        if (existing == null) {
            return;
        }
        try {
            platform.stop(existing);
        } catch (Exception ignored) {
        }
        try {
            platform.release(existing);
        } catch (Exception ignored) {
        }
    }

    /** Gives up held focus so the mic owner can reclaim it. */
    public void abandonFocus() {
        if (focus == null) {
            return;
        }
        platform.abandonFocus(focus);
        focus = null;
        focusUsage = -1;
    }

    public boolean holdsFocus() {
        return focus != null;
    }

    /**
     * Silences the session at once and keeps its buffered audio; later clips
     * are written but not played until {@link #resume}. Focus is untouched.
     * Returns false when {@code sessionCurrent} says the session is gone.
     */
    public synchronized boolean pause(BooleanSupplier sessionCurrent) {
        if (!sessionCurrent.getAsBoolean()) {
            return false;
        }
        if (!paused) {
            paused = true;
            pauses++;
            T existing = track;
            if (existing != null) {
                platform.pause(existing);
            }
        }
        return true;
    }

    /** Continues a paused session where it stopped; false when nothing was paused. */
    public synchronized boolean resume(BooleanSupplier sessionCurrent) {
        if (!paused || !sessionCurrent.getAsBoolean()) {
            return false;
        }
        paused = false;
        T existing = track;
        if (existing != null) {
            platform.play(existing);
        }
        notifyAll();
        return true;
    }

    public synchronized boolean isPaused() {
        return paused;
    }

    /** Blocks while paused and {@code active}; returns the milliseconds spent waiting. */
    public synchronized long awaitResumed(BooleanSupplier active) throws InterruptedException {
        if (!paused) {
            return 0;
        }
        long start = System.nanoTime();
        while (paused && active.getAsBoolean()) {
            wait(100);
        }
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
    }

    /**
     * Writes all whole 16-bit samples of {@code pcm} to {@code target},
     * waiting out a pause that leaves the track accepting nothing. Returns
     * false when {@code active} turns false or the track is replaced,
     * otherwise whether anything was written.
     */
    public boolean writeFully(T target, byte[] pcm, BooleanSupplier active, Writer<T> writer) throws IOException {
        int offset = 0;
        int remaining = pcm.length & ~1;
        while (remaining > 0) {
            if (!active.getAsBoolean() || current() != target) {
                return false;
            }
            boolean pausedBefore;
            long pausesBefore;
            synchronized (this) {
                pausedBefore = paused;
                pausesBefore = pauses;
            }
            int written = writer.write(target, pcm, offset, remaining);
            if (written < 0) {
                throw new IOException("AudioTrack write failed: " + written);
            }
            if (written == 0) {
                long waited;
                try {
                    waited = awaitResumed(() -> active.getAsBoolean() && current() == target);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return false;
                }
                boolean pausedSince;
                synchronized (this) {
                    pausedSince = paused || pauses != pausesBefore;
                }
                if (!pausedBefore && !pausedSince && waited <= 0) {
                    throw new IOException("AudioTrack write failed: " + written);
                }
                continue;
            }
            offset += written;
            remaining -= written;
        }
        return offset > 0;
    }
}
