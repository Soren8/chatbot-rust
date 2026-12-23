package com.chatbot.app.util;

/**
 * Decides when {@code MainActivity} shows the offline screen for a native
 * page load. The WebView reports no error while a connection attempt hangs
 * (packets silently dropped), so a load that has not committed a page within
 * {@link #TIMEOUT_MS} counts as unreachable. A server that answers later
 * dismisses the screen again.
 *
 * <p>Pure Java (no Android imports); see {@code ServerLoadWatchdogTest}.
 */
public final class ServerLoadWatchdog {
    public static final long TIMEOUT_MS = 8_000;

    /** Single-slot main-thread timer. */
    public interface Timer {
        void schedule(Runnable action, long delayMs);

        void cancel();
    }

    /** Offline screen visibility. */
    public interface Screen {
        void showOffline();

        void hideOffline();
    }

    private final Timer timer;
    private final Screen screen;
    private boolean awaitingPage;

    public ServerLoadWatchdog(Timer timer, Screen screen) {
        this.timer = timer;
        this.screen = screen;
    }

    /** The app asked the WebView to load the server. */
    public void onLoadRequested() {
        awaitingPage = true;
        timer.cancel();
        screen.hideOffline();
        timer.schedule(screen::showOffline, TIMEOUT_MS);
    }

    /** A main-frame page committed; after a failure this is only the error page. */
    public void onPageCommitted() {
        if (!awaitingPage) {
            return;
        }
        awaitingPage = false;
        timer.cancel();
        screen.hideOffline();
    }

    /** The WebView reported a main-frame network or HTTP error. */
    public void onLoadFailed() {
        awaitingPage = false;
        timer.cancel();
        screen.showOffline();
    }

    /** True from a load request until a page commits or an error is reported. */
    public boolean isConnecting() {
        return awaitingPage;
    }

    public void dispose() {
        awaitingPage = false;
        timer.cancel();
    }
}
