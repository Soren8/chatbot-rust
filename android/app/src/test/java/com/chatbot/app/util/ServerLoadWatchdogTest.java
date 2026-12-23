package com.chatbot.app.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class ServerLoadWatchdogTest {
    private static final class FakeTimer implements ServerLoadWatchdog.Timer {
        Runnable action;
        long delayMs;

        @Override
        public void schedule(Runnable action, long delayMs) {
            this.action = action;
            this.delayMs = delayMs;
        }

        @Override
        public void cancel() {
            action = null;
        }

        void fire() {
            Runnable due = action;
            action = null;
            if (due != null) {
                due.run();
            }
        }
    }

    private final class FakeScreen implements ServerLoadWatchdog.Screen {
        boolean offline;
        boolean connectingAtLastUpdate;

        @Override
        public void showOffline() {
            offline = true;
        }

        @Override
        public void hideOffline() {
            offline = false;
            connectingAtLastUpdate = watchdog.isConnecting();
        }
    }

    private final FakeTimer timer = new FakeTimer();
    private final FakeScreen screen = new FakeScreen();
    private final ServerLoadWatchdog watchdog = new ServerLoadWatchdog(timer, screen);

    @Test
    public void hangingLoadThatNeverReportsAnErrorOffersOfflineScreen() {
        watchdog.onLoadRequested();
        assertFalse(screen.offline);
        assertEquals(ServerLoadWatchdog.TIMEOUT_MS, timer.delayMs);
        timer.fire();
        assertTrue(screen.offline);
    }

    @Test
    public void loadedPageCancelsTimeout() {
        watchdog.onLoadRequested();
        watchdog.onPageCommitted();
        timer.fire();
        assertFalse(screen.offline);
    }

    @Test
    public void slowServerThatAnswersAfterTimeoutDismissesOfflineScreen() {
        watchdog.onLoadRequested();
        timer.fire();
        watchdog.onPageCommitted();
        assertFalse(screen.offline);
    }

    @Test
    public void reportedErrorShowsOfflineScreenAndSurvivesErrorPageCommit() {
        watchdog.onLoadRequested();
        watchdog.onLoadFailed();
        assertTrue(screen.offline);
        watchdog.onPageCommitted();
        assertTrue(screen.offline);
    }

    @Test
    public void retryHidesOfflineScreenAndTimesOutAgain() {
        watchdog.onLoadRequested();
        watchdog.onLoadFailed();
        watchdog.onLoadRequested();
        assertFalse(screen.offline);
        timer.fire();
        assertTrue(screen.offline);
    }

    @Test
    public void connectingFromLoadRequestUntilPageOrError() {
        assertFalse(watchdog.isConnecting());
        watchdog.onLoadRequested();
        assertTrue("immediately, before any timeout", watchdog.isConnecting());
        assertTrue("visible to the screen update", screen.connectingAtLastUpdate);
        watchdog.onPageCommitted();
        assertFalse(watchdog.isConnecting());
        assertFalse(screen.connectingAtLastUpdate);
        watchdog.onLoadRequested();
        watchdog.onLoadFailed();
        assertFalse(watchdog.isConnecting());
    }

    @Test
    public void disposedWatchdogNeverTouchesScreen() {
        watchdog.onLoadRequested();
        watchdog.dispose();
        timer.fire();
        assertFalse(screen.offline);
    }
}
