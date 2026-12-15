package com.chatbot.app.audio;

import android.media.AudioAttributes;
import android.media.AudioManager;
import android.os.Build;

/** API-24-compatible wrapper for the API-26 audio-focus request objects. */
public final class AudioFocusCompat {
    private AudioFocusCompat() {}

    public static final class Focus {
        private final Object request;
        private final AudioManager.OnAudioFocusChangeListener listener;
        public final boolean granted;

        private Focus(Object request, AudioManager.OnAudioFocusChangeListener listener,
                boolean granted) {
            this.request = request;
            this.listener = listener;
            this.granted = granted;
        }
    }

    /** The platform focus calls behind each API branch. */
    public interface Platform {
        int requestLegacy(AudioManager.OnAudioFocusChangeListener listener, int legacyStream);

        /** Builds and requests an API-26 focus request; returns the request object. */
        Object buildRequest(AudioManager.OnAudioFocusChangeListener listener, AudioAttributes attributes);

        int requestModern(Object request);

        void abandonLegacy(AudioManager.OnAudioFocusChangeListener listener);

        void abandonModern(Object request);
    }

    public static Focus request(AudioManager manager,
            AudioManager.OnAudioFocusChangeListener listener,
            AudioAttributes attributes, int legacyStream) {
        if (manager == null) return null;
        return request(new ManagerPlatform(manager), Build.VERSION.SDK_INT,
                listener, attributes, legacyStream);
    }

    public static void abandon(AudioManager manager, Focus focus) {
        if (manager == null) return;
        abandon(new ManagerPlatform(manager), Build.VERSION.SDK_INT, focus);
    }

    public static Focus request(Platform platform, int sdkInt,
            AudioManager.OnAudioFocusChangeListener listener,
            AudioAttributes attributes, int legacyStream) {
        if (platform == null || listener == null) return null;
        if (sdkInt >= Build.VERSION_CODES.O) {
            Object request = platform.buildRequest(listener, attributes);
            int result = platform.requestModern(request);
            return new Focus(request, listener, result == AudioManager.AUDIOFOCUS_REQUEST_GRANTED);
        }
        int result = platform.requestLegacy(listener, legacyStream);
        return new Focus(null, listener, result == AudioManager.AUDIOFOCUS_REQUEST_GRANTED);
    }

    public static void abandon(Platform platform, int sdkInt, Focus focus) {
        if (platform == null || focus == null) return;
        if (sdkInt >= Build.VERSION_CODES.O && focus.request != null) {
            platform.abandonModern(focus.request);
        } else {
            platform.abandonLegacy(focus.listener);
        }
    }

    private static final class ManagerPlatform implements Platform {
        private final AudioManager manager;

        ManagerPlatform(AudioManager manager) {
            this.manager = manager;
        }

        @Override
        public int requestLegacy(AudioManager.OnAudioFocusChangeListener listener, int legacyStream) {
            return manager.requestAudioFocus(listener, legacyStream, AudioManager.AUDIOFOCUS_GAIN);
        }

        @Override
        public Object buildRequest(AudioManager.OnAudioFocusChangeListener listener,
                AudioAttributes attributes) {
            return Api26.build(listener, attributes);
        }

        @Override
        public int requestModern(Object request) {
            return Api26.request(manager, request);
        }

        @Override
        public void abandonLegacy(AudioManager.OnAudioFocusChangeListener listener) {
            manager.abandonAudioFocus(listener);
        }

        @Override
        public void abandonModern(Object request) {
            Api26.abandon(manager, request);
        }
    }

    /** Keep API-26 types out of the helper loaded on API 24/25. */
    private static final class Api26 {
        static Object build(AudioManager.OnAudioFocusChangeListener listener,
                AudioAttributes attributes) {
            return new android.media.AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN)
                    .setAudioAttributes(attributes)
                    .setOnAudioFocusChangeListener(listener)
                    .build();
        }

        static int request(AudioManager manager, Object request) {
            return manager.requestAudioFocus((android.media.AudioFocusRequest) request);
        }

        static void abandon(AudioManager manager, Object request) {
            manager.abandonAudioFocusRequest((android.media.AudioFocusRequest) request);
        }
    }
}
