package com.chatbot.app.audio;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;
import org.junit.Test;

/** Clip GET retry, status and consumed-clip outcomes, with every diagnostic captured. */
public final class TtsClipFetcherTest {
    private static final String SECRET_URL = "https://server.example/tts_stream/SECRET-BEARER-TOKEN";

    private static final class Captured implements TtsClipFetcher.Diagnostics {
        final List<String> lines = new ArrayList<>();
        final List<String> reports = new ArrayList<>();

        @Override
        public void debug(String message) {
            lines.add("D " + message);
        }

        @Override
        public void error(String message) {
            lines.add("E " + message);
        }

        @Override
        public void report(String message) {
            reports.add(message);
        }

        void assertNoSecret() {
            for (String line : lines) assertFalse("log leaked the playback URL: " + line, line.contains("SECRET"));
            for (String line : reports) assertFalse("report leaked the playback URL: " + line, line.contains("SECRET"));
        }
    }

    private final Captured diagnostics = new Captured();
    private final List<Long> sleeps = new ArrayList<>();
    private int attempts;

    private String alwaysFails() throws IOException {
        attempts++;
        throw new IOException("download failed for " + SECRET_URL);
    }

    @Test
    public void failingClipStopsAfterBoundedAttemptsWithGrowingWaits() {
        IOException thrown = assertThrows(IOException.class,
                () -> TtsClipFetcher.fetch(this::alwaysFails, () -> true, sleeps::add, diagnostics));
        assertEquals("one failing sentence must not retry forever", TtsClipFetcher.MAX_CLIP_ATTEMPTS, attempts);
        assertEquals(List.of(700L, 1400L, 2100L), sleeps);
        assertTrue(thrown.getMessage().contains("download failed"));
        assertEquals(List.of("voice: tts clip failed after retries"), diagnostics.reports);
        assertEquals("one line per failed attempt", 4, diagnostics.lines.size());
        diagnostics.assertNoSecret();
    }

    @Test
    public void backoffIsCappedForLongRuns() {
        assertEquals(3000L, TtsClipFetcher.backoffMs(10));
    }

    @Test
    public void retryRecoversFromABlip() throws IOException {
        String clip = TtsClipFetcher.fetch(() -> {
            if (++attempts == 1) throw new IOException("reset by " + SECRET_URL);
            return "clip";
        }, () -> true, sleeps::add, diagnostics);
        assertEquals("clip", clip);
        assertEquals(List.of(700L), sleeps);
        assertTrue("a recovered clip is not reported", diagnostics.reports.isEmpty());
        diagnostics.assertNoSecret();
    }

    @Test
    public void expiredTokenIsNeverRetried() {
        assertThrows(TtsClipOutcome.ExpiredToken.class, () -> TtsClipFetcher.fetch(() -> {
            attempts++;
            throw new TtsClipOutcome.ExpiredToken();
        }, () -> true, sleeps::add, diagnostics));
        assertEquals(1, attempts);
        assertTrue(sleeps.isEmpty());
    }

    @Test
    public void stopDuringBackoffAbandonsTheClip() throws IOException {
        boolean[] active = {true};
        String clip = TtsClipFetcher.fetch(this::alwaysFails, () -> active[0],
                ms -> active[0] = false, diagnostics);
        assertNull(clip);
        assertEquals("no attempt after the session stopped", 1, attempts);
    }

    @Test
    public void inactiveSessionFetchesNothing() throws IOException {
        assertNull(TtsClipFetcher.fetch(this::alwaysFails, () -> false, sleeps::add, diagnostics));
        assertEquals(0, attempts);
    }

    @Test
    public void responseStatusesMapToReadSkipExpireOrRetry() throws IOException {
        assertTrue(TtsClipFetcher.readBody(200, diagnostics));
        assertFalse("401 skips the clip", TtsClipFetcher.readBody(401, diagnostics));
        assertFalse("403 skips the clip", TtsClipFetcher.readBody(403, diagnostics));
        assertThrows(TtsClipOutcome.ExpiredToken.class, () -> TtsClipFetcher.readBody(404, diagnostics));
        IOException retryable = assertThrows(IOException.class, () -> TtsClipFetcher.readBody(503, diagnostics));
        assertFalse(retryable instanceof TtsClipOutcome.ExpiredToken);
        assertEquals(List.of("voice: tts clip non-retryable code=401",
                "voice: tts clip non-retryable code=403",
                "voice: tts clip non-retryable code=404"), diagnostics.reports);
        assertTrue(diagnostics.lines.contains("D GET code=200"));
        assertTrue(diagnostics.lines.contains("E GET non-retryable code=404"));
    }

    @Test
    public void consumedClipOutcomes() throws InterruptedException {
        List<String> played = new ArrayList<>();
        TtsClipFetcher.Player<String> player = clip -> played.add(clip);

        assertEquals(TtsClipOutcome.PLAYED,
                TtsClipFetcher.consume(() -> "a", () -> true, player, diagnostics));
        assertEquals("an inactive session never plays", TtsClipOutcome.FAILED,
                TtsClipFetcher.consume(() -> "b", () -> false, player, diagnostics));
        assertEquals("a skipped clip is not a success", TtsClipOutcome.FAILED,
                TtsClipFetcher.consume(() -> null, () -> true, player, diagnostics));
        assertEquals("an unplayed write is not a success", TtsClipOutcome.FAILED,
                TtsClipFetcher.consume(() -> "c", () -> true, clip -> false, diagnostics));
        assertEquals(List.of("a"), played);

        assertEquals(TtsClipOutcome.EXPIRED, TtsClipFetcher.consume(() -> {
            throw new ExecutionException(new TtsClipOutcome.ExpiredToken());
        }, () -> true, player, diagnostics));
        assertEquals(TtsClipOutcome.FAILED, TtsClipFetcher.consume(() -> {
            throw new ExecutionException(new IOException(SECRET_URL));
        }, () -> true, player, diagnostics));
        assertEquals(TtsClipOutcome.FAILED, TtsClipFetcher.consume(() -> "d", () -> true, clip -> {
            throw new IOException("write failed " + SECRET_URL);
        }, diagnostics));
        assertEquals(List.of("E clip download failed", "E clip download failed",
                "E clip playback failed; stopping queue"), diagnostics.lines);
        diagnostics.assertNoSecret();
    }

    @Test
    public void interruptedWaitPropagates() {
        InterruptedException interrupted = new InterruptedException();
        InterruptedException thrown = assertThrows(InterruptedException.class,
                () -> TtsClipFetcher.consume(() -> {
                    throw interrupted;
                }, () -> true, clip -> true, diagnostics));
        assertSame(interrupted, thrown);
    }

    @Test
    public void decodedPcmPerClipIsCapped() throws IOException {
        assertTrue("a five-minute 24 kHz mono clip fits",
                TtsClipFetcher.MAX_DECODED_PCM_BYTES >= 5L * 60 * 24000 * 2);
        assertTrue("the cap stays far below what 8 MiB of low-bitrate Opus decodes to",
                TtsClipFetcher.MAX_DECODED_PCM_BYTES <= 32L * 1024 * 1024);
        TtsClipFetcher.checkDecodedPcm(0);
        TtsClipFetcher.checkDecodedPcm(TtsClipFetcher.MAX_DECODED_PCM_BYTES);
        assertThrows(IOException.class,
                () -> TtsClipFetcher.checkDecodedPcm(TtsClipFetcher.MAX_DECODED_PCM_BYTES + 1));
    }
}
