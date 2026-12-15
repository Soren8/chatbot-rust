package com.chatbot.app.car;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Pure wire formats for the car voice turn: WAV upload, JSON strings and session identity. */
public final class CarVoiceCodec {
    private static final Pattern CSRF_META =
            Pattern.compile("<meta name=\"csrf-token\" content=\"([^\"]+)\"");

    private CarVoiceCodec() {}

    /** 16-bit PCM in a canonical 44-byte RIFF/WAVE header. */
    public static byte[] wrapPcmAsWav(byte[] pcm, int sampleRate, int channels) {
        int byteRate = sampleRate * channels * 2;
        int dataLen = pcm.length;
        int totalLen = dataLen + 36;
        ByteBuffer header = ByteBuffer.allocate(44).order(ByteOrder.LITTLE_ENDIAN);
        header.put("RIFF".getBytes());
        header.putInt(totalLen);
        header.put("WAVE".getBytes());
        header.put("fmt ".getBytes());
        header.putInt(16);
        header.putShort((short) 1); // PCM
        header.putShort((short) channels);
        header.putInt(sampleRate);
        header.putInt(byteRate);
        header.putShort((short) (channels * 2));
        header.putShort((short) 16);
        header.put("data".getBytes());
        header.putInt(dataLen);
        byte[] out = new byte[44 + dataLen];
        System.arraycopy(header.array(), 0, out, 0, 44);
        System.arraycopy(pcm, 0, out, 44, dataLen);
        return out;
    }

    /** A quoted JSON string literal; null becomes the empty string. */
    public static String escapeJson(String s) {
        if (s == null) return "\"\"";
        StringBuilder sb = new StringBuilder();
        sb.append('"');
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    /** The page's CSRF token, or null when the page has none (no session). */
    public static String csrfToken(String html) {
        Matcher match = CSRF_META.matcher(html);
        return match.find() ? match.group(1) : null;
    }

    /**
     * Request headers carrying the admitted identity: the WebView's cookies
     * for the turn origin and, once known, the CSRF token for mutations.
     */
    public static Map<String, String> identityHeaders(String cookie, String csrfToken) {
        Map<String, String> headers = new LinkedHashMap<>();
        if (cookie != null) headers.put("Cookie", cookie);
        if (csrfToken != null && !csrfToken.isEmpty()) headers.put("X-CSRF-Token", csrfToken);
        return headers;
    }
}
