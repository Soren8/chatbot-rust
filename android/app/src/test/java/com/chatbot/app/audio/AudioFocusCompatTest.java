package com.chatbot.app.audio;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.media.AudioManager;
import java.util.ArrayList;
import java.util.List;
import org.junit.Test;

/** Both API branches of the focus adapter run against a recording platform. */
public final class AudioFocusCompatTest {
    private static final class RecordingPlatform implements AudioFocusCompat.Platform {
        final List<String> calls = new ArrayList<>();
        final Object request = new Object();
        int result = AudioManager.AUDIOFOCUS_REQUEST_GRANTED;
        Object abandonedRequest;
        AudioManager.OnAudioFocusChangeListener abandonedListener;

        @Override
        public int requestLegacy(AudioManager.OnAudioFocusChangeListener listener, int legacyStream) {
            calls.add("requestLegacy:" + legacyStream);
            return result;
        }

        @Override
        public Object buildRequest(AudioManager.OnAudioFocusChangeListener listener,
                android.media.AudioAttributes attributes) {
            calls.add("build");
            return request;
        }

        @Override
        public int requestModern(Object built) {
            calls.add("requestModern");
            return built == request ? result : AudioManager.AUDIOFOCUS_REQUEST_FAILED;
        }

        @Override
        public void abandonLegacy(AudioManager.OnAudioFocusChangeListener listener) {
            calls.add("abandonLegacy");
            abandonedListener = listener;
        }

        @Override
        public void abandonModern(Object built) {
            calls.add("abandonModern");
            abandonedRequest = built;
        }
    }

    private final AudioManager.OnAudioFocusChangeListener listener = change -> {};

    @Test
    public void api25UsesLegacyStreamFocusAndAbandonsTheSameListener() {
        RecordingPlatform platform = new RecordingPlatform();
        AudioFocusCompat.Focus focus = AudioFocusCompat.request(platform, 25, listener, null,
                AudioManager.STREAM_MUSIC);
        assertTrue("granted legacy focus", focus.granted);
        assertEquals(List.of("requestLegacy:" + AudioManager.STREAM_MUSIC), platform.calls);

        AudioFocusCompat.abandon(platform, 25, focus);
        assertEquals("abandonLegacy", platform.calls.get(1));
        assertTrue("legacy abandon must pass the requesting listener", platform.abandonedListener == listener);
    }

    @Test
    public void api26BuildsAttributeRequestAndAbandonsThatRequest() {
        RecordingPlatform platform = new RecordingPlatform();
        AudioFocusCompat.Focus focus = AudioFocusCompat.request(platform, 26, listener, null,
                AudioManager.STREAM_MUSIC);
        assertTrue("granted API 26 focus", focus.granted);
        assertEquals(List.of("build", "requestModern"), platform.calls);

        AudioFocusCompat.abandon(platform, 26, focus);
        assertEquals("abandonModern", platform.calls.get(2));
        assertTrue("API 26 abandon must pass the built request", platform.abandonedRequest == platform.request);
    }

    @Test
    public void deniedFocusIsReportedNotGranted() {
        RecordingPlatform platform = new RecordingPlatform();
        platform.result = AudioManager.AUDIOFOCUS_REQUEST_FAILED;
        assertFalse(AudioFocusCompat.request(platform, 30, listener, null, AudioManager.STREAM_MUSIC).granted);
        assertFalse(AudioFocusCompat.request(platform, 24, listener, null, AudioManager.STREAM_MUSIC).granted);
    }

    @Test
    public void missingListenerOrFocusTouchesNothing() {
        RecordingPlatform platform = new RecordingPlatform();
        assertNull(AudioFocusCompat.request(platform, 30, null, null, AudioManager.STREAM_MUSIC));
        AudioFocusCompat.abandon(platform, 30, null);
        assertTrue(platform.calls.isEmpty());
    }
}
