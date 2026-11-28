package com.chatbot.app;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class NativeVoiceTtsPluginSourceTest {
    private static final String TTS = SourceFiles.read(
            "android/app/src/main/java/com/chatbot/app/NativeVoiceTts/NativeVoiceTtsPlugin.java");
    private static final String MIC_PLUGIN =
            SourceFiles.read("android/app/src/main/java/com/chatbot/app/NativeMic/NativeMicPlugin.java");
    private static final String OPUS_DECODER =
            SourceFiles.read("android/app/src/main/java/com/chatbot/app/audio/OggOpusStreamDecoder.java");

    private static String method(String signature, String message) {
        return JavaMethodBodies.require(TTS, signature, message);
    }

    /**
     * Each clip accumulates decoded PCM through end-of-stream, rejects stale or
     * truncated generations, and only then hands one complete AudioClip to the queue.
     */
    @Test
    public void nativeVoiceTtsQueuesCompleteClipsAfterPrerollAccumulation() {
        String wav = method("private AudioClip streamWavToTrack(", "streaming WAV decode path");
        assertTrue(
                "WAV path must decode, accumulate, then queue one complete clip",
                wav.contains("takePcm") && wav.contains("preroll.write(pcm)") && wav.contains("new AudioClip"));
        assertTrue(
                "stale or truncated clips must be rejected before queueing",
                wav.contains("hasIncompleteData") && wav.contains("isGenerationActive"));
        assertTrue(
                "native TTS must stream with a preroll jitter buffer and reject stale/truncated clips",
                TTS.contains("playUrlToTrackOnce")
                        && TTS.contains("playbackGeneration")
                        && TTS.contains("isGenerationActive")
                        && TTS.contains("hasIncompleteData"));
        assertTrue(
                "do not buffer the whole WAV before AudioTrack write",
                !TTS.contains("downloadUrl")
                        && !TTS.contains("readAllBytes")
                        && !TTS.contains("downloaded fully")
                        && !TTS.contains("playing what we have"));
    }

    /** /tts_stream serves Ogg-Opus; the plugin must sniff the content type and decode Opus clips. */
    @Test
    public void nativeVoiceTtsDecodesOpusClips() {
        assertTrue(
                "opus clips must be routed to the opus decoder by content type",
                TTS.contains("streamOpusToClip") && TTS.contains("getContentType"));
        assertTrue(
                "truncated opus clips must be rejected like truncated WAV clips",
                TTS.contains("sawOpusHead") && TTS.contains("hasIncompleteData"));
        assertTrue(
                "the opus decoder must demux Ogg, decode via concentus, and stream PCM",
                OPUS_DECODER.contains("concentus")
                        && OPUS_DECODER.contains("OggS")
                        && OPUS_DECODER.contains("OpusHead")
                        && OPUS_DECODER.contains("takePcm"));
        assertTrue(
                "the decoder must import the published concentus package matching the "
                        + "io.github.jaredmdobson:concentus Gradle coordinates (org.concentus "
                        + "does not exist in that artifact and breaks the Android build)",
                OPUS_DECODER.contains("io.github.jaredmdobson.concentus"));
    }

    @Test
    public void voiceHttpRetriesTtsOnSpottyLinks() {
        String worker = JavaMethodBodies.find(TTS, "private void workerLoop(");
        boolean workerKillsSession = worker != null
                && worker.contains("stopPlaybackInternal(false)")
                && worker.contains("notifyError");
        assertTrue(
                "one dropped TTS clip must not abort the rest of the queue",
                TTS.contains("playUrlToTrackOnce") && !workerKillsSession);
        assertTrue(
                "stopping voice mode must interrupt an in-flight native TTS HTTP read",
                TTS.contains("activeConnection")
                        && TTS.contains("connectionLock")
                        && TTS.contains("connection.disconnect()"));
        String start = method(
                "private AudioClip playUrlToTrackOnce(", "NativeVoiceTts.playUrlToTrackOnce must be declared");
        int activeConnection = JavaMethodBodies.indexOf(
                start, "activeConnections.add(conn)", "native TTS must publish its active connection");
        int generationCheck = start.indexOf("if (!isGenerationActive(generation))", activeConnection);
        assertTrue(
                "native TTS must re-check generation after publishing the connection", generationCheck >= 0);
        int responseCode = JavaMethodBodies.indexOf(
                start, "conn.getResponseCode()", "native TTS must open the HTTP response");
        assertTrue(
                "stop must be able to cancel a connection created just before a session replacement",
                activeConnection < generationCheck && generationCheck < responseCode);
    }

    /** Back-to-back clip retries on a blipping link all die together. */
    @Test
    public void nativeTtsClipRetriesWaitOutTheBlip() {
        String body = method("private AudioClip playUrlToTrack(String urlStr", "playUrlToTrack must be declared");
        assertTrue(
                "clip GET retries must back off so a brief connectivity blip does not exhaust all attempts",
                body.contains("CLIP_RETRY_BACKOFF_MS"));
        int sleep = JavaMethodBodies.indexOf(body, "Thread.sleep", "backoff must actually sleep");
        assertTrue(
                "a stop during backoff must abort the retry immediately",
                body.substring(sleep).contains("isGenerationActive"));
    }

    /**
     * A fresh session begins with a teardown stop(); an unconditional 'ended'
     * event from it lands on the new session's listener and kills it at birth.
     */
    @Test
    public void nativeTtsStopDoesNotEmitEndedWithoutAnActiveSession() {
        String stop = method("private void stopPlaybackInternal(", "stopPlaybackInternal must be declared");
        int wasActive = JavaMethodBodies.indexOf(
                stop,
                "boolean wasActive = sessionActive.getAndSet(false)",
                "stop must capture whether a session was actually active");
        int notify = JavaMethodBodies.indexOf(
                stop, "notifySessionEnded()", "stop must keep the ended notification for real sessions");
        assertTrue(
                "an idle stop must not emit 'ended'; the stale event kills the session begun right after it",
                stop.substring(0, notify).contains("notifyStopped && wasActive"));
        assertTrue("active state must be captured before teardown", wasActive < notify);
        assertTrue(
                "beginSession/play must still mark the session active", TTS.contains("sessionActive.set(true)"));
    }

    /** Audio is queued ahead so network drops cause a pause, not skipped sentences. */
    @Test
    public void nativeVoiceTtsQueuesAudioAheadWithoutSkippingSentences() {
        assertTrue(
                "native TTS must bound parallel downloads and buffered clips ahead of playback",
                TTS.contains("TtsDownloadQueue<AudioClip>")
                        && TTS.contains("DOWNLOAD_CONCURRENCY")
                        && TTS.contains("MAX_QUEUED_CLIPS"));
        assertTrue(
                "clip fetching must not give up after a fixed 3-attempt cap and drop the sentence; it must retry while the session is active",
                !TTS.contains("STREAM_ATTEMPTS") && !TTS.contains("attempt < STREAM_ATTEMPTS"));
        String worker = method("private void workerLoop(long generation,", "workerLoop must be declared");
        assertTrue(
                "workerLoop must consume complete clips in queue order and release playback capacity",
                worker.contains("queue.poll")
                        && worker.contains("pending.await()")
                        && worker.contains("writePcmToTrack")
                        && worker.contains("queue.complete(pending)"));
        String enqueue = method("public void enqueue(PluginCall call)", "enqueue must be declared");
        assertTrue(
                "enqueue must schedule fetching through the bounded ordered queue",
                enqueue.contains("queue.offer") && enqueue.contains("playUrlToTrack"));
    }

    @Test
    public void manualTtsPlayInVoiceModeReliablyCoexistsOnAndroid() {
        assertTrue(
                "beginSession must return generation to tie playbackState events to the active session",
                TTS.contains("ret.put(\"generation\", gen)")
                        || TTS.contains("ret.put(\"generation\", playbackGeneration.get())"));
        assertTrue(
                "notifyStarted and notifySessionEnded must pass session generation",
                TTS.contains("ret.put(\"generation\", generation)"));
        String stop = method("private void stopPlaybackInternal(", "stopPlaybackInternal must be declared");
        assertTrue(
                "stop must interrupt playback, close the download scheduler, and disconnect every active transfer",
                stop.contains("t.interrupt()")
                        && stop.contains("queue.close()")
                        && stop.contains("connection.disconnect()"));
    }

    @Test
    public void nativeTtsAudioFocusAndSpeakerRoutingDuringVoiceMode() {
        String reclaim = JavaMethodBodies.require(
                MIC_PLUGIN, "void reclaimAudioFocus(", "reclaimAudioFocus must be declared");
        assertTrue(
                "reclaimAudioFocus must not steal focus while the coordinator reports an active TTS session",
                reclaim.contains("isTtsSessionActive"));
        String stop = method("private void stopPlaybackInternal(", "stopPlaybackInternal must be declared");
        assertTrue(
                "stopPlaybackInternal must release focus and notify NativeMic to reclaim focus",
                stop.contains("AudioFocusCompat.abandon(am, currentFocusRequest)")
                        && stop.contains("reclaimAudioFocusIfPresent"));
    }

    @Test
    public void streamingTtsStartsOnFirstSentenceWithoutWaitingForGenerationComplete() {
        String ensureTrack = method("private AudioTrack ensureTrackPlaying(", "ensureTrackPlaying must be declared");
        assertFalse(
                "AudioTrack buffer should not be 256KB which can delay initial hardware playback threshold",
                ensureTrack.contains("1024 * 256"));
    }

    @Test
    public void unifiedAndroidAudioOutputAndReliableRouting() {
        String findSpeaker = method(
                "private AudioDeviceInfo findBuiltInSpeaker(", "findBuiltInSpeaker must be declared");
        assertFalse(
                "findBuiltInSpeaker must not pass communication devices to AudioTrack.setPreferredDevice",
                findSpeaker.contains("getAvailableCommunicationDevices"));
        assertTrue(
                "findBuiltInSpeaker must query AudioManager.GET_DEVICES_OUTPUTS for AudioTrack output routing",
                findSpeaker.contains("GET_DEVICES_OUTPUTS"));
        String stop = method("private void stopPlaybackInternal(", "stopPlaybackInternal must be declared");
        assertTrue(
                "stopPlaybackInternal must only notify NativeMic to reclaim focus when notifyStopped is true, not during beginSession(false)",
                stop.contains("if (notifyStopped)") || stop.contains("if (!sessionActive.get() && notifyStopped)"));
    }

    @Test
    public void nativeTtsDownloaderBoundsClipRetriesToAvoidHeadOfLineStalls() {
        String retry = method("private AudioClip playUrlToTrack(String urlStr", "playUrlToTrack must be declared");
        assertTrue(
                "playUrlToTrack must bound attempts so one failing clip skips instead of retrying forever and head-blocking later sentences",
                retry.contains("MAX_CLIP_ATTEMPTS") && retry.contains("attempt <"));
        assertTrue(
                "bounded retries must still back off between attempts for brief blips",
                retry.contains("CLIP_RETRY_BACKOFF_MS"));
    }

    @Test
    public void nativeTtsRequestsAudioFocusOncePerTrackNotPerSentence() {
        String ensure = method("private AudioTrack ensureTrackPlaying(", "ensureTrackPlaying must be declared");
        assertTrue(
                "reuse must require identical usage and rate; a voice enter/exit usage flip recreates even at the same rate",
                ensure.contains("TtsAudioPolicy.shouldRecreateTrack") && ensure.contains("trackUsage"));
        String focus = method("private void requestAudioFocus(boolean", "requestAudioFocus(usage) must be declared");
        assertTrue(
                "reusing the active AudioTrack must not re-request focus per sentence; usage change refreshes once",
                focus.contains("TtsAudioPolicy.shouldRefreshFocus") && focus.contains("focusUsage"));
        assertTrue(
                "track creation must never write a stream volume",
                !ensure.contains("setStreamVolume") && !ensure.contains("adjustStreamVolume"));
        assertTrue(
                "track creation must still route to the speaker when the owned route holds communication",
                ensure.contains("setPreferredDevice") && ensure.contains("TtsAudioPolicy.preferBuiltInSpeaker"));
    }

    @Test
    public void nativeTtsBodyStallsTimeoutSoonerThanSynthesis() {
        String fetch = JavaMethodBodies.find(TTS, "private AudioClip playUrlToTrackOnce(");
        if (fetch == null) {
            fetch = method("private void playUrlToTrackOnce(", "playUrlToTrackOnce must be declared");
        }
        int headers = JavaMethodBodies.indexOf(fetch, "conn.getResponseCode()", "headers must be read");
        int bodyTimeout = JavaMethodBodies.indexOf(
                fetch,
                "conn.setReadTimeout(CLIP_BODY_STALL_MS)",
                "after synthesis, a stalled audio body must trigger a bounded retry");
        assertTrue("synthesis must retain its longer header timeout", bodyTimeout > headers);
    }
}
