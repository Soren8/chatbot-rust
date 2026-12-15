package com.chatbot.app.car;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import org.junit.Test;

public final class CarVoiceCodecTest {
    @Test
    public void wavHeaderDescribes16BitMonoPcm() {
        byte[] pcm = {1, 2, 3, 4, 5, 6};
        byte[] wav = CarVoiceCodec.wrapPcmAsWav(pcm, 16000, 1);
        ByteBuffer header = ByteBuffer.wrap(wav).order(ByteOrder.LITTLE_ENDIAN);

        assertEquals(44 + pcm.length, wav.length);
        assertEquals("RIFF", new String(wav, 0, 4, StandardCharsets.US_ASCII));
        assertEquals("RIFF size counts everything after it", 36 + pcm.length, header.getInt(4));
        assertEquals("WAVEfmt ", new String(wav, 8, 8, StandardCharsets.US_ASCII));
        assertEquals(16, header.getInt(16));
        assertEquals("PCM format", 1, header.getShort(20));
        assertEquals("mono", 1, header.getShort(22));
        assertEquals(16000, header.getInt(24));
        assertEquals("byte rate", 32000, header.getInt(28));
        assertEquals("block align", 2, header.getShort(32));
        assertEquals("bits per sample", 16, header.getShort(34));
        assertEquals("data", new String(wav, 36, 4, StandardCharsets.US_ASCII));
        assertEquals(pcm.length, header.getInt(40));
        assertArrayEquals(pcm, Arrays.copyOfRange(wav, 44, wav.length));
    }

    @Test
    public void jsonStringsEscapeQuotesBackslashesAndControlCharacters() {
        assertEquals("\"\"", CarVoiceCodec.escapeJson(null));
        assertEquals("\"plain\"", CarVoiceCodec.escapeJson("plain"));
        assertEquals("\"say \\\"hi\\\"\\\\now\\n\\r\\tdone\"",
                CarVoiceCodec.escapeJson("say \"hi\"\\now\n\r\tdone"));
        assertEquals("non-ASCII text passes through", "\"caf\u00e9 \u2603\"", CarVoiceCodec.escapeJson("caf\u00e9 \u2603"));
    }

    @Test
    public void jsonStringsEscapeEveryOtherControlCharacter() {
        assertEquals("raw U+0000-U+001F is invalid inside a JSON string",
                "\"a\\u0000b\\u0008c\\u000cd\\u001be\\u001f\"",
                CarVoiceCodec.escapeJson("a\u0000b\bc\fd\u001be\u001f"));
    }

    @Test
    public void csrfTokenComesFromThePageMeta() {
        assertEquals("tok-123", CarVoiceCodec.csrfToken(
                "<head><meta name=\"csrf-token\" content=\"tok-123\"></head>"));
        assertNull("a page without a session token has none", CarVoiceCodec.csrfToken("<head></head>"));
    }

    @Test
    public void identityCarriesTheWebViewCookieAndCsrfOnceKnown() {
        assertEquals(Map.of("Cookie", "session=s; remember-a=r", "X-CSRF-Token", "tok"),
                CarVoiceCodec.identityHeaders("session=s; remember-a=r", "tok"));
        assertEquals("before the first page load no CSRF header is sent",
                Map.of("Cookie", "session=s"), CarVoiceCodec.identityHeaders("session=s", ""));
        assertEquals(Map.of(), CarVoiceCodec.identityHeaders(null, ""));
    }
}
