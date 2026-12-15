package com.chatbot.app.audio;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import android.media.AudioAttributes;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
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
        int pauses;
        int plays;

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
            track.plays++;
        }

        @Override
        public void pause(Track track) {
            track.playing = false;
            track.pauses++;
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

    @Test
    public void pauseHoldsTheTrackSilentAcrossLaterClipsAndResumeContinuesIt() {
        Track track = ensure(24000, true);
        assertTrue(controller.pause(() -> true));
        assertFalse("pause silences output at once", track.playing);
        assertTrue("a second pause is idempotent", controller.pause(() -> true));
        assertEquals(1, track.pauses);

        Track next = ensure(24000, true);
        assertSame("a clip written while paused reuses the paused track", track, next);
        assertFalse("a clip written while paused must not restart output", track.playing);

        assertTrue(controller.resume(() -> true));
        assertTrue(track.playing);
        assertFalse("buffered audio is kept, never stopped or released",
                track.stopped || track.released);
        assertEquals(1, platform.created.size());
        assertEquals("resume never re-requests focus", List.of(COMM), platform.focusRequests);
        assertTrue("pause never abandons focus", platform.focusAbandons.isEmpty());
        assertFalse("a second resume is a no-op", controller.resume(() -> true));
        assertEquals(2, track.plays);
    }

    @Test
    public void trackCreatedWhilePausedStaysSilentUntilResume() {
        assertTrue("an active session pauses before its first clip plays", controller.pause(() -> true));
        Track track = ensure(24000, false);
        assertFalse(track.playing);
        assertTrue(controller.resume(() -> true));
        assertTrue(track.playing);
    }

    @Test
    public void staleOrStoppedSessionPauseAndResumeAreNoOps() {
        TtsPlaybackSession session = new TtsPlaybackSession();
        long old = session.begin();
        Track track = ensure(24000, true);
        session.finishStop(false, session.beginStop(), generation -> {});
        session.begin();
        assertFalse(controller.pause(() -> session.isCurrent(old)));
        assertTrue(track.playing);
        assertEquals(0, track.pauses);

        long current = session.generation();
        assertTrue(controller.pause(() -> session.isCurrent(current)));
        session.beginStop();
        controller.releaseTrack();
        assertFalse("stop leaves no pause behind", controller.resume(() -> true));
        assertFalse(controller.isPaused());

        Track fresh = ensure(24000, true);
        assertTrue("the next session plays at once", fresh.playing);
    }

    @Test
    public void awaitResumedBlocksOnlyWhilePausedAndWakesOnResumeOrStop() throws Exception {
        assertEquals(0, controller.awaitResumed(() -> true));

        controller.pause(() -> true);
        long[] waited = {-1};
        Thread waiter = new Thread(() -> {
            try {
                waited[0] = controller.awaitResumed(() -> true);
            } catch (InterruptedException ignored) {
            }
        });
        waiter.start();
        waiter.join(300);
        assertTrue("drain must wait out a pause", waiter.isAlive());
        controller.resume(() -> true);
        waiter.join(2000);
        assertFalse(waiter.isAlive());
        assertTrue("reports the paused time so drain can extend its deadline", waited[0] >= 250);

        controller.pause(() -> true);
        Thread stopped = new Thread(() -> {
            try {
                controller.awaitResumed(() -> true);
            } catch (InterruptedException ignored) {
            }
        });
        stopped.start();
        stopped.join(100);
        assertTrue(stopped.isAlive());
        controller.releaseTrack();
        stopped.join(2000);
        assertFalse("stop wakes a waiter", stopped.isAlive());
    }

    /** A MODE_STREAM track: while paused it accepts only what fits its buffer, then returns 0. */
    private TtsTrackController.Writer<Track> pausedTrackWriter(int capacity, AtomicInteger total) {
        AtomicInteger buffered = new AtomicInteger();
        return (track, pcm, offset, length) -> {
            int accepted = length;
            if (controller.isPaused()) {
                accepted = Math.min(length, capacity - buffered.get());
                buffered.addAndGet(accepted);
            }
            total.addAndGet(accepted);
            return accepted;
        };
    }

    private Thread writeInBackground(Track track, byte[] pcm, AtomicBoolean active,
            TtsTrackController.Writer<Track> writer, Boolean[] result, Throwable[] error) {
        Thread thread = new Thread(() -> {
            try {
                result[0] = controller.writeFully(track, pcm, active::get, writer);
            } catch (Throwable e) {
                error[0] = e;
            }
        });
        thread.start();
        return thread;
    }

    @Test
    public void writesWaitOutAPauseInsteadOfFailingAndFinishOnResume() throws Exception {
        Track track = ensure(24000, true);
        controller.pause(() -> true);
        AtomicInteger total = new AtomicInteger();
        Boolean[] result = {null};
        Throwable[] error = {null};
        Thread writer = writeInBackground(track, new byte[1000], new AtomicBoolean(true),
                pausedTrackWriter(100, total), result, error);

        writer.join(300);
        assertNull("a full buffer while paused is not a write failure", error[0]);
        assertTrue("the write waits out the pause", writer.isAlive());
        assertEquals(100, total.get());

        assertTrue(controller.resume(() -> true));
        writer.join(2000);
        assertFalse(writer.isAlive());
        assertNull(error[0]);
        assertEquals(Boolean.TRUE, result[0]);
        assertEquals(1000, total.get());
    }

    @Test
    public void stopWhilePausedEndsTheWriteWithoutFailing() throws Exception {
        Track track = ensure(24000, true);
        controller.pause(() -> true);
        AtomicBoolean active = new AtomicBoolean(true);
        Boolean[] result = {null};
        Throwable[] error = {null};
        Thread writer = writeInBackground(track, new byte[1000], active,
                pausedTrackWriter(100, new AtomicInteger()), result, error);

        writer.join(300);
        assertNull(error[0]);
        assertTrue(writer.isAlive());
        active.set(false);
        controller.releaseTrack();
        writer.join(2000);
        assertFalse(writer.isAlive());
        assertNull("stop is not a write failure", error[0]);
        assertEquals(Boolean.FALSE, result[0]);
    }

    @Test
    public void zeroWriteWhileNotPausedStillFails() {
        Track track = ensure(24000, true);
        try {
            controller.writeFully(track, new byte[1000], () -> true, (t, pcm, offset, length) -> 0);
            fail("expected IOException");
        } catch (IOException e) {
            assertEquals("AudioTrack write failed: 0", e.getMessage());
        }
    }

    @Test
    public void negativeWriteFails() {
        Track track = ensure(24000, true);
        try {
            controller.writeFully(track, new byte[1000], () -> true, (t, pcm, offset, length) -> -3);
            fail("expected IOException");
        } catch (IOException e) {
            assertEquals("AudioTrack write failed: -3", e.getMessage());
        }
    }
}
