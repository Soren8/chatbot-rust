package com.chatbot.app.util;

import java.util.function.BooleanSupplier;

/**
 * Routing decisions for the identity-aware proxy sign-in in
 * {@code MainActivity}: which WebView navigations leave for the native
 * start request, what a returning App Link callback does, and when the
 * proxy-page Change server button shows.
 *
 * <p>Pure Java (no Android imports); see {@code SignInRouterTest}.
 */
public final class SignInRouter {
    /** What to do with a VIEW intent that may be a sign-in callback. */
    public enum Callback {
        /** Not a sign-in callback for the selected server; the pending marker is untouched. */
        IGNORE,
        /** A callback with no fresh pending sign-in (stale, replayed, or foreign). */
        NO_PENDING,
        /** A matched callback for a fresh pending sign-in: complete it natively. */
        COMPLETE,
    }

    private SignInRouter() {
    }

    /** Only a main-frame navigation to the selected server's start URL runs natively. */
    public static boolean interceptStart(boolean isMainFrame, String serverUrl, String url) {
        return isMainFrame && url != null && IapSignIn.isStartUrl(serverUrl, url);
    }

    /**
     * Callback routing. The single-use pending marker is consumed only for a
     * matched callback URL, so unrelated links never cancel a sign-in.
     */
    public static Callback routeCallback(String serverUrl, String callbackUrl,
            BooleanSupplier consumePending) {
        if (callbackUrl == null || !IapSignIn.isCallbackUrl(serverUrl, callbackUrl)) {
            return Callback.IGNORE;
        }
        if (!consumePending.getAsBoolean()) {
            return Callback.NO_PENDING;
        }
        return Callback.COMPLETE;
    }

    /** The native Change server button shows on proxy pages unless locked or offline. */
    public static boolean showProxyServerButton(boolean onProxyPage, boolean locked,
            boolean offlineShown) {
        return onProxyPage && !locked && !offlineShown;
    }
}
