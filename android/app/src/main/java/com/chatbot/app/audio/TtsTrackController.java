package com.chatbot.app.audio;

import android.media.AudioAttributes;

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

        void setFullVolume(T track);

        void stop(T track);

        void release(T track);
    }

    public interface CreatedListener<T> {
        void onCreated(T track);
    }

    private final Platform<T, F> platform;
    private volatile T track;
    private volatile int trackSampleRate;
    private volatile int trackUsage = AudioAttributes.USAGE_MEDIA;
    private volatile int focusUsage = -1;
    private F focus;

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
     * the track and reports the new one to {@code created}.
     */
    public T ensurePlaying(int sampleRate, boolean inCommunication, CreatedListener<T> created) {
        int desiredUsage = TtsAudioPolicy.playbackUsage(inCommunication);
        T existing = track;
        if (!TtsAudioPolicy.shouldRecreateTrack(existing != null,
                trackUsage, trackSampleRate, desiredUsage, sampleRate)) {
            if (!platform.isPlaying(existing)) {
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
        platform.play(next);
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

    /** Stops and releases the live track, then forgets it. */
    public void releaseTrack() {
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
}
