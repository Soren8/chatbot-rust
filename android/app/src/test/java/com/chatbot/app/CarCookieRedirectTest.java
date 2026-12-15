package com.chatbot.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * Android Auto requests attach the WebView's credential cookies by hand, so
 * they must not follow redirects: HttpURLConnection keeps a manually set
 * Cookie header on a redirect to another host.
 */
public final class CarCookieRedirectTest {
    private static final String VOICE_SCREEN =
            "android/app/src/main/java/com/chatbot/app/car/VoiceScreen.java";

    @Test
    public void applyIdentityDisablesRedirectsBeforeAttachingCookies() {
        String body = SourceFiles.between(SourceFiles.read(VOICE_SCREEN),
                "private void applyIdentity(", "private void refreshIdentity(");
        int noFollow = body.indexOf("setInstanceFollowRedirects(false)");
        int header = body.indexOf("setRequestProperty(");
        assertTrue("applyIdentity attaches the identity headers", header >= 0);
        assertTrue("redirects must be disabled before the cookie header is set",
                noFollow >= 0 && noFollow < header);
    }

    @Test
    public void everyCarConnectionGoesThroughApplyIdentity() {
        String source = SourceFiles.read(VOICE_SCREEN);
        int connections = count(source, ".openConnection()");
        int identityCalls = count(source, "applyIdentity(") - 1;
        assertTrue(connections > 0);
        assertEquals("each car connection must take its cookies from applyIdentity",
                connections, identityCalls);
        assertFalse("cookies are attached only inside applyIdentity",
                source.contains("setRequestProperty(\"Cookie\""));
    }

    @Test
    public void turnErrorsLogOnlyTheExceptionClass() {
        String source = SourceFiles.read(VOICE_SCREEN);
        assertFalse("a /tts_stream/<token> URL in the message must not reach the log",
                source.contains("\"ERROR handleUtterance\", e)"));
        assertFalse(source.contains("\"playTts stream read error\", e)"));
    }

    private static int count(String text, String needle) {
        int n = 0;
        for (int i = text.indexOf(needle); i >= 0; i = text.indexOf(needle, i + needle.length())) n++;
        return n;
    }
}
