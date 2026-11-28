package com.chatbot.app.audio;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import android.media.AudioAttributes;
import java.util.ArrayList;
import java.util.List;
import org.junit.Test;

/**
 * Native TTS player/focus ownership against a recording platform: matching
 * attributes per route, focus once per track, recreation on usage or rate
 * change, speaker preference only on an owned route without a headset.
 */
public final class TtsTrackControllerTest {
    private static final int MEDIA = AudioAttributes.USAGE_MEDIA;
    private static final int COMM = AudioAttributes.USAGE_VOICE_COMMUNICATION;

    private static final class Track {
        final int usage;
        final boolean legacyMusic;
        final int rate;
        final int bufferBytes;
        boolean preferredSpeaker;
        boolean playing;
        boolean stopped;
        boolean released;
        boolean fullVolume;

        Track(int usage, boolean legacyMusic, int rate, int bufferBytes) {
            this.usage = usage;
            this.legacyMusic = legacyMusic;
            this.rate = rate;
            this.bufferBytes = bufferBytes;
        }
    }

    private static final class Platform implements TtsTrackController.Platform<Track, Integer> {
        final List<Track> created = new ArrayList<>();
        final List<Integer> focusRequests = new ArrayList<>();
        final List<Integer> focusAbandons = new ArrayList<>();
        boolean audioManager = true;
        boolean headset;
        int minBuffer = 3840;

        @Override
        public boolean focusAvailable() {
            return audioManager;
        }

        @Override
        public Integer requestFocus(int usage) {
            focusRequests.add(usage);
            return usage;
        }

        @Override
        public void abandonFocus(Integer focus) {
            focusAbandons.add(focus);
        }

        @Override
        public int minBufferBytes(int sampleRate) {
            return minBuffer;
        }

        @Override
        public Track create(int usage, boolean legacyMusicStream, int sampleRate, int bufferBytes) {
            Track track = new Track(usage, legacyMusicStream, sampleRate, bufferBytes);
            created.add(track);
            return track;
        }

        @Override
        public boolean hasHeadsetOrBluetooth() {
            return headset;
        }

        @Override
        public void preferBuiltInSpeaker(Track track) {
            track.preferredSpeaker = true;
        }

        @Override
        public boolean isPlaying(Track track) {
            return track.playing;
        }

        @Override
        public void play(Track track) {
            track.playing = true;
        }

        @Override
        public void setFullVolume(Track track) {
            track.fullVolume = true;
        }

        @Override
        public void stop(Track track) {
            track.playing = false;
            track.stopped = true;
        }

        @Override
        public void release(Track track) {
            track.released = true;
        }
    }

    private final Platform platform = new Platform();
    private final TtsTrackController<Track, Integer> controller = new TtsTrackController<>(platform, 24000);
    private final List<Track> started = new ArrayList<>();

    private Track ensure(int rate, boolean inCommunication) {
        return controller.ensurePlaying(rate, inCommunication, started::add);
    }

    @Test
    public void standaloneTtsPlaysMediaWithMusicMappingAndMatchingFocus() {
        Track track = ensure(24000, false);
        assertEquals(MEDIA, track.usage);
        assertTrue("media keeps the STREAM_MUSIC legacy mapping", track.legacyMusic);
        assertEquals(List.of(MEDIA), platform.focusRequests);
        assertFalse("standalone never forces the speaker", track.preferredSpeaker);
        assertTrue(track.playing && track.fullVolume);
        assertEquals(List.of(track), started);
    }

    @Test
    public void voiceRoutePlaysCommunicationOnTheSpeakerWithMatchingFocus() {
        Track track = ensure(24000, true);
        assertEquals(COMM, track.usage);
        assertFalse("communication omits the legacy mapping that would overwrite it", track.legacyMusic);
        assertEquals(List.of(COMM), platform.focusRequests);
        assertTrue(track.preferredSpeaker);
    }

    @Test
    public void headsetKeepsCommunicationWithoutForcingTheSpeaker() {
        platform.headset = true;
        Track track = ensure(24000, true);
        assertEquals(COMM, track.usage);
        assertFalse(track.preferredSpeaker);
    }

    @Test
    public void sameUsageAndRateReusesTheTrackWithoutRequestingFocusPerSentence() {
        Track first = ensure(24000, true);
        first.playing = false;
        Track second = ensure(24000, true);
        assertSame(first, second);
        assertTrue("a paused reused track resumes", second.playing);
        assertEquals(1, platform.created.size());
        assertEquals(List.of(COMM), platform.focusRequests);
        assertEquals("'started' fires once per created track", 1, started.size());
    }

    @Test
    public void voiceEnterAndExitRecreateTheTrackAndRefreshFocusOnce() {
        Track media = ensure(24000, false);
        Track comm = ensure(24000, true);
        assertNotSame(media, comm);
        assertTrue(media.stopped && media.released);
        assertEquals(COMM, comm.usage);
        assertEquals(List.of(MEDIA, COMM), platform.focusRequests);
        assertEquals(List.of(MEDIA), platform.focusAbandons);

        Track back = ensure(24000, false);
        assertEquals(MEDIA, back.usage);
        assertTrue(back.legacyMusic);
        assertEquals(List.of(MEDIA, COMM, MEDIA), platform.focusRequests);
    }

    @Test
    public void rateChangeRecreatesTheTrackButKeepsHeldFocus() {
        Track first = ensure(24000, true);
        Track second = ensure(48000, true);
        assertNotSame(first, second);
        assertEquals(48000, second.rate);
        assertEquals(48000, controller.sampleRate());
        assertEquals(List.of(COMM), platform.focusRequests);
    }

    @Test
    public void bufferIsFourMinimumsWithA64KiBFloor() {
        assertEquals(64 * 1024, ensure(24000, false).bufferBytes);
        platform.minBuffer = 20000;
        assertEquals(80000, ensure(48000, false).bufferBytes);
    }

    @Test
    public void stopReleasesTrackAndFocusSoTheNextSessionStartsFresh() {
        Track track = ensure(24000, true);
        controller.releaseTrack();
        controller.abandonFocus();
        assertTrue(track.stopped && track.released);
        assertNull(controller.current());
        assertFalse(controller.holdsFocus());
        assertEquals(List.of(COMM), platform.focusAbandons);

        controller.abandonFocus();
        assertEquals("focus is abandoned once", 1, platform.focusAbandons.size());

        Track next = ensure(24000, true);
        assertNotSame(track, next);
        assertEquals(List.of(COMM, COMM), platform.focusRequests);
    }

    @Test
    public void missingAudioManagerStillPlaysWithoutTouchingFocus() {
        platform.audioManager = false;
        Track track = ensure(24000, false);
        assertTrue(track.playing);
        assertTrue(platform.focusRequests.isEmpty());
        assertFalse(controller.holdsFocus());
    }

    @Test
    public void detachForgetsTheTrackBeforeReleasingIt() {
        Track track = ensure(24000, false);
        controller.detachTrack();
        assertNull(controller.current());
        assertTrue(track.released);
    }
}
