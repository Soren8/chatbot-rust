package com.chatbot.app.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Test;

public class SignInRouterTest {
    private static final String SERVER = "https://chat.example";

    @Test
    public void onlyMainFrameStartOnSelectedServerLeavesWebView() {
        assertTrue(SignInRouter.interceptStart(true, SERVER, SERVER + "/oauth2/google/start"));
        assertTrue(SignInRouter.interceptStart(true, SERVER, SERVER + "/oauth2/github/start?rd=%2F"));
        assertFalse("sub-frame start stays in the WebView",
                SignInRouter.interceptStart(false, SERVER, SERVER + "/oauth2/google/start"));
        assertFalse("other origin stays in the WebView",
                SignInRouter.interceptStart(true, SERVER, "https://evil.example/oauth2/google/start"));
        assertFalse("callback is not a start",
                SignInRouter.interceptStart(true, SERVER, SERVER + "/oauth2/google/callback"));
        assertFalse("app page stays in the WebView",
                SignInRouter.interceptStart(true, SERVER, SERVER + "/chat"));
        assertFalse(SignInRouter.interceptStart(true, SERVER, null));
    }

    @Test
    public void unrelatedLinksAreIgnoredWithoutConsumingPending() {
        AtomicInteger consumed = new AtomicInteger();
        for (String url : new String[] {
                null,
                SERVER + "/chat",
                SERVER + "/oauth2/google/start",
                "https://other.example/oauth2/google/callback?code=x",
                "http://chat.example/oauth2/google/callback?code=x",
        }) {
            assertEquals(url, SignInRouter.Callback.IGNORE,
                    SignInRouter.routeCallback(SERVER, url, () -> {
                        consumed.incrementAndGet();
                        return true;
                    }));
        }
        assertEquals("pending marker untouched by unrelated links", 0, consumed.get());
    }

    @Test
    public void matchedCallbackCompletesOnlyWithFreshPending() {
        String callback = SERVER + "/oauth2/github/callback?code=c&state=s";
        AtomicInteger consumed = new AtomicInteger();
        assertEquals(SignInRouter.Callback.COMPLETE,
                SignInRouter.routeCallback(SERVER, callback, () -> {
                    consumed.incrementAndGet();
                    return true;
                }));
        assertEquals(SignInRouter.Callback.NO_PENDING,
                SignInRouter.routeCallback(SERVER, callback, () -> {
                    consumed.incrementAndGet();
                    return false;
                }));
        assertEquals("pending consumed once per matched callback", 2, consumed.get());
    }

    @Test
    public void replayedCallbackIsRejectedAfterPendingWasConsumed() {
        long[] since = {1_000};
        PendingSignIn pending = new PendingSignIn(new PendingSignIn.Store() {
            @Override
            public long since() {
                return since[0];
            }

            @Override
            public void save(long value) {
                since[0] = value;
            }

            @Override
            public void clear() {
                since[0] = 0;
            }
        }, () -> 2_000);
        String callback = SERVER + "/oauth2/google/callback?code=c";
        assertEquals(SignInRouter.Callback.COMPLETE,
                SignInRouter.routeCallback(SERVER, callback, pending::consume));
        assertEquals(SignInRouter.Callback.NO_PENDING,
                SignInRouter.routeCallback(SERVER, callback, pending::consume));
    }

    @Test
    public void changeServerButtonShowsWhileConnectingAndOnProxyPages() {
        assertTrue("proxy page", SignInRouter.showChangeServerButton(true, false, false, false));
        assertTrue("connecting", SignInRouter.showChangeServerButton(false, true, false, false));
        assertFalse("app page loaded", SignInRouter.showChangeServerButton(false, false, false, false));
        for (boolean connecting : new boolean[] {false, true}) {
            assertFalse("hidden behind the lock overlay",
                    SignInRouter.showChangeServerButton(true, connecting, true, false));
            assertFalse("offline overlay has its own entry",
                    SignInRouter.showChangeServerButton(true, connecting, false, true));
        }
    }
}
