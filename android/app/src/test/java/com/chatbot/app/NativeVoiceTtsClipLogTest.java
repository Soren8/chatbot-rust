package com.chatbot.app;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.Map;
import org.junit.Test;

public class NativeVoiceTtsClipLogTest {
    private static final String NATIVE_TTS_PATH =
            "android/app/src/main/java/com/chatbot/app/NativeVoiceTts/NativeVoiceTtsPlugin.java";
    private static final String SHIPPED_METHODS = "/* SHIPPED_METHODS */";

    @Test
    public void nativeTtsUrlFailuresDoNotLogThrowableContent() {
        String section = SourceFiles.between(SourceFiles.read(NATIVE_TTS_PATH),
                "private void workerLoop(", "private AudioClip playUrlToTrackOnce(");
        assertTrue(TTS_LOG_HARNESS.contains(SHIPPED_METHODS));
        ForkedJavaHarness.run("Phase4TtsLogTest", java.util.List.of(),
                Map.of("Phase4TtsLogTest.java", TTS_LOG_HARNESS.replace(
                        SHIPPED_METHODS, "private void workerLoop(" + section)),
                "android/app/src/main/java/com/chatbot/app/audio/TtsClipOutcome.java");
    }

    @Test
    public void nativeTtsClipConsumptionReportsPlayedExpiredOrFailed() {
        String source = SourceFiles.read(NATIVE_TTS_PATH);
        String worker = SourceFiles.between(source,
                "private void workerLoop(", "private AudioClip playUrlToTrackOnce(");
        String download = SourceFiles.between(source,
                "private AudioClip playUrlToTrackOnce(", "private AudioClip streamWavToTrack(");
        assertTrue("legacy slot-release event must carry the explicit terminal clip outcome",
                worker.contains("event.put(\"type\", \"clipConsumed\")")
                        && worker.contains("event.put(\"outcome\", outcome)"));
        assertTrue("playback and download errors must not be indistinguishable consumed successes",
                worker.contains("TtsClipOutcome.PLAYED")
                        && worker.contains("TtsClipOutcome.FAILED")
                        && worker.contains("TtsClipOutcome.forFailure(cause)")
                        && worker.contains("if (!TtsClipOutcome.PLAYED.equals(outcome))"));
        assertTrue("expired token must cross retry plumbing as a distinct renewal outcome",
                download.contains("TtsClipOutcome.isExpiredHttpStatus(code)")
                        && download.contains("throw new TtsClipOutcome.ExpiredToken()"));
    }

    @Test
    public void nativeTtsResponseLogsNeverContainPlaybackUrl() {
        String request = SourceFiles.between(SourceFiles.read(NATIVE_TTS_PATH),
                "private AudioClip playUrlToTrackOnce(", "private AudioClip streamWavToTrack(");
        String[] lines = request.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (line.contains("Log.d(") || line.contains("Log.e(")) {
                for (String sensitive : new String[] {"urlStr", "+ url", "+ token", "tts_stream/"}) {
                    assertFalse("NativeVoiceTts downloader line " + (i + 1) + " leaks bearer URL ("
                            + sensitive + "): " + line, line.contains(sensitive));
                }
            }
        }
        assertTrue("successful response diagnostic must retain only status code",
                request.contains("Log.d(TAG, \"GET code=\" + code)"));
        assertTrue("non-retryable diagnostic must retain only status code",
                request.contains("Log.e(TAG, \"GET non-retryable code=\" + code)"));
    }

    private static final String TTS_LOG_HARNESS = """
            import java.io.IOException;
            import java.util.ArrayList;
            import java.util.List;
            import java.util.concurrent.ExecutionException;
            import java.util.concurrent.TimeUnit;
            import com.chatbot.app.audio.TtsClipOutcome;

            public class Phase4TtsLogTest {
                static final String TAG = "NativeVoiceTts";
                static final String SECRET = "https://server.example/tts_stream/SECRET-BEARER-TOKEN";
                static final int QUEUE_POLL_MS = 100, MAX_CLIP_ATTEMPTS = 4, CLIP_RETRY_BACKOFF_MS = 1;
                boolean active = true;
                Flag endOfQueueMarked = new Flag();
                List<String> events = new ArrayList<>();
                int attempts;

                /* SHIPPED_METHODS */

                boolean isGenerationActive(long generation) { return active; }
                AudioClip playUrlToTrackOnce(String url, long generation) throws IOException {
                    attempts++;
                    throw new IOException("download failed for " + url);
                }
                boolean writePcmToTrack(int rate, byte[] pcm, long generation) throws IOException { return true; }
                void drainPlaybackBuffer() {}
                void stopPlaybackInternal(boolean notify) { active = false; }
                void releaseAudioTrack(long generation) { active = false; }
                void notifyListeners(String name, JSObject event) { events.add(event.get("type").toString()); }

                static void check(String scenario, String diagnostic) {
                    for (String entry : Log.messages) {
                        if (entry.contains(SECRET)) throw new AssertionError(scenario + " leaked bearer URL: " + entry);
                    }
                    if (Log.messages.stream().noneMatch(entry -> entry.contains(diagnostic)))
                        throw new AssertionError(scenario + " lost diagnostic " + diagnostic + ": " + Log.messages);
                    Log.messages.clear();
                }
                public static void main(String[] args) throws Exception {
                    Phase4TtsLogTest retry = new Phase4TtsLogTest();
                    try { retry.playUrlToTrack(SECRET, 1); throw new AssertionError("retry failure must propagate"); }
                    catch (IOException expected) {}
                    if (retry.attempts != MAX_CLIP_ATTEMPTS) throw new AssertionError("retry count: " + retry.attempts);
                    check("download_io_exception", "attempt");

                    Phase4TtsLogTest failedClip = new Phase4TtsLogTest();
                    failedClip.workerLoop(1, new TtsDownloadQueue<>(new ExecutionException(new IOException(SECRET))));
                    if (!failedClip.events.equals(List.of("clipConsumed"))) throw new AssertionError("failed clip was not consumed");
                    check("queue_execution_exception", "clip download failed");

                    Phase4TtsLogTest failedLoop = new Phase4TtsLogTest();
                    failedLoop.workerLoop(1, new TtsDownloadQueue<>(new IllegalStateException(SECRET)));
                    check("loop_runtime_exception", "playback loop error");
                }
                static class AudioClip { int sampleRate; byte[] pcm; }
                static class Flag { boolean get() { return true; } }
                static class JSObject extends java.util.HashMap<String, Object> {}
                static class ClientLogReporter { static void report(String tag, String text) {} }
                static class Log {
                    static List<String> messages = new ArrayList<>();
                    static void e(String tag, String message, Throwable cause) { messages.add(message + " " + cause); }
                    static void e(String tag, String message) { messages.add(message); }
                }
                static class TtsDownloadQueue<T> {
                    Exception failure;
                    int polls;
                    TtsDownloadQueue(Exception failure) { this.failure = failure; }
                    Clip<T> poll(long timeout, TimeUnit unit) throws InterruptedException {
                        if (polls++ == 0 && failure instanceof ExecutionException) return new Clip<>((ExecutionException) failure);
                        if (failure instanceof RuntimeException) throw (RuntimeException) failure;
                        return null;
                    }
                    boolean isIdle() { return true; }
                    void complete(Clip<T> clip) {}
                    void close() {}
                    static class Clip<T> {
                        String id = SECRET;
                        ExecutionException failure;
                        Clip(ExecutionException failure) { this.failure = failure; }
                        T await() throws ExecutionException { throw failure; }
                    }
                }
            }
            """;
}
