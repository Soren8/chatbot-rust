package com.chatbot.app;

import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * Native requests that attach the WebView's credential cookies by hand must
 * not follow redirects: HttpURLConnection keeps a manually set Cookie header
 * on a redirect to another host, which would hand session and enc_key
 * cookies to that host.
 */
public final class NativeCookieRedirectTest {
    private static final String TTS =
            "android/app/src/main/java/com/chatbot/app/NativeVoiceTts/NativeVoiceTtsPlugin.java";
    private static final String REPORTER =
            "android/app/src/main/java/com/chatbot/app/util/ClientLogReporter.java";

    private static void assertNoRedirectBeforeCookie(String path, String methodStart, String methodEnd) {
        String body = SourceFiles.between(SourceFiles.read(path), methodStart, methodEnd);
        int noFollow = body.indexOf("setInstanceFollowRedirects(false)");
        int cookie = body.indexOf("setRequestProperty(\"Cookie\"");
        assertTrue(path + " attaches cookies", cookie >= 0);
        assertTrue(path + " must disable redirects before attaching cookies",
                noFollow >= 0 && noFollow < cookie);
    }

    @Test
    public void ttsClipGetDoesNotFollowRedirectsWithCookies() {
        assertNoRedirectBeforeCookie(TTS, "private AudioClip playUrlToTrackOnce(", "private AudioClip streamWavToTrack(");
    }

    @Test
    public void clientLogPostDoesNotFollowRedirectsWithCookies() {
        assertNoRedirectBeforeCookie(REPORTER, "private static void postOnce(", "Log.d(TAG, \"report code=\"");
    }
}
