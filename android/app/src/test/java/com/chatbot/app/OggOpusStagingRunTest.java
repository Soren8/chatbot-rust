package com.chatbot.app;

import java.util.Collections;
import org.junit.Test;

/**
 * The real Ogg-Opus decoder, compiled against a deterministic concentus stub:
 * PCM is identical for any chunking (checked against an independent reference
 * at 48 kHz and through the 24 kHz decimator), and parsed pages are consumed so
 * retained staging stays bounded instead of growing with the clip. Measuring
 * retained ByteArrayOutputStream capacity needs {@code --add-opens java.base/java.io}.
 */
public final class OggOpusStagingRunTest {
    private static final String HARNESS = "android/app/src/test/resources/audio_perf/";

    @Test
    public void oggOpusDecoderConsumesPagesAndKeepsPcmIdentical() {
        ForkedJavaHarness.run("com.chatbot.app.audio.OggOpusStagingTest",
                Collections.singletonList("--add-opens=java.base/java.io=ALL-UNNAMED"),
                Collections.emptyMap(),
                "android/app/src/main/java/com/chatbot/app/audio/OggOpusStreamDecoder.java",
                HARNESS + "OpusDecoder.java",
                HARNESS + "OpusException.java",
                HARNESS + "OggOpusStagingTest.java");
    }
}
