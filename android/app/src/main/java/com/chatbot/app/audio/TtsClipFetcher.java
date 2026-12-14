package com.chatbot.app.audio;

import java.io.IOException;
import java.util.concurrent.ExecutionException;
import java.util.function.BooleanSupplier;

/**
 * Clip GET retry, response-status and consumed-clip outcome decisions for
 * native TTS. Diagnostics never carry the playback URL (it holds a bearer
 * token) or throwable text.
 */
public final class TtsClipFetcher {
    /** Initial try plus three retries, so one bad sentence skips instead of head-blocking the queue. */
    public static final int MAX_CLIP_ATTEMPTS = 4;
    /** Backoff before retry i is i times this step, capped at MAX_BACKOFF_MS: a blipping link fails back-to-back attempts. */
    public static final int CLIP_RETRY_BACKOFF_MS = 700;
    static final long MAX_BACKOFF_MS = 3000L;
    /** Decoded PCM per clip: five minutes of 24 kHz mono 16-bit, far above any sentence. */
    public static final long MAX_DECODED_PCM_BYTES = 5L * 60 * 24000 * 2;

    private TtsClipFetcher() {}

    public interface Attempt<C> {
        C fetchOnce() throws IOException;
    }

    public interface Sleeper {
        void sleep(long ms) throws InterruptedException;
    }

    public interface Diagnostics {
        void debug(String message);

        void error(String message);

        /** Uploadable VOICE-ERROR report. */
        void report(String message);
    }

    public interface Pending<C> {
        C await() throws InterruptedException, ExecutionException;
    }

    public interface Player<C> {
        boolean play(C clip) throws IOException;
    }

    public static long backoffMs(int attempt) {
        return Math.min((long) CLIP_RETRY_BACKOFF_MS * attempt, MAX_BACKOFF_MS);
    }

    /**
     * Fetches one clip with bounded attempts, waiting out a brief blip
     * between them. Returns null when the session ends; an expired token
     * propagates at once without retry.
     */
    public static <C> C fetch(Attempt<C> attempt, BooleanSupplier active, Sleeper sleeper,
            Diagnostics diagnostics) throws IOException {
        IOException last = null;
        for (int i = 0; i < MAX_CLIP_ATTEMPTS && active.getAsBoolean(); i++) {
            if (!active.getAsBoolean()) {
                return null;
            }
            if (i > 0) {
                try {
                    sleeper.sleep(backoffMs(i));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw last != null ? last : new IOException("playback interrupted");
                }
                if (!active.getAsBoolean()) {
                    return null;
                }
            }
            try {
                return attempt.fetchOnce();
            } catch (IOException e) {
                if (e instanceof TtsClipOutcome.ExpiredToken) throw e;
                last = e;
                diagnostics.error("playUrlToTrack attempt " + i + " failed");
            }
        }
        if (last != null) {
            diagnostics.report("voice: tts clip failed after retries");
            throw last;
        }
        return null;
    }

    /** Fails the clip once its decoded PCM exceeds {@link #MAX_DECODED_PCM_BYTES}. */
    public static void checkDecodedPcm(long decodedBytes) throws IOException {
        if (decodedBytes > MAX_DECODED_PCM_BYTES) {
            throw new IOException("Decoded clip too large");
        }
    }

    /**
     * Returns true when the body should be read; false skips the clip.
     * Throws {@link TtsClipOutcome.ExpiredToken} for 404 and a retryable
     * IOException for other non-2xx statuses.
     */
    public static boolean readBody(int code, Diagnostics diagnostics) throws IOException {
        diagnostics.debug("GET code=" + code);
        if (code == 404 || code == 401 || code == 403) {
            diagnostics.error("GET non-retryable code=" + code);
            diagnostics.report("voice: tts clip non-retryable code=" + code);
            if (TtsClipOutcome.isExpiredHttpStatus(code)) {
                throw new TtsClipOutcome.ExpiredToken();
            }
            return false;
        }
        if (code < 200 || code >= 300) {
            throw new IOException("HTTP " + code);
        }
        return true;
    }

    /** Waits for the head clip, plays it while active, and names the terminal outcome. */
    public static <C> String consume(Pending<C> pending, BooleanSupplier active, Player<C> player,
            Diagnostics diagnostics) throws InterruptedException {
        String outcome = TtsClipOutcome.FAILED;
        try {
            C clip = pending.await();
            if (clip != null && active.getAsBoolean() && player.play(clip)) {
                outcome = TtsClipOutcome.PLAYED;
            }
        } catch (ExecutionException e) {
            outcome = TtsClipOutcome.forFailure(e.getCause());
            diagnostics.error("clip download failed");
        } catch (IOException e) {
            outcome = TtsClipOutcome.FAILED;
            diagnostics.error("clip playback failed; stopping queue");
        }
        return outcome;
    }
}
