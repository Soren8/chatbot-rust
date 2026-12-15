package com.chatbot.app.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.Test;

public class AppLockTest {
    private static final long GRACE = 60_000;

    private static final class MapStore implements AppLock.Store {
        final Map<String, Object> values = new HashMap<>();

        @Override
        public void saveLocked() {
            values.put("unlock_required", true);
        }

        @Override
        public void saveUnlocked() {
            values.remove("backgrounded_at");
            values.put("unlock_required", false);
        }

        @Override
        public void saveBackgroundedAt(long elapsedRealtime) {
            values.put("backgrounded_at", elapsedRealtime);
        }

        @Override
        public void clearBackgroundedAt() {
            values.remove("backgrounded_at");
        }
    }

    private static final class FakeAuthenticator implements AppLock.Authenticator {
        boolean available = true;
        AppLock.Outcome pending;
        int prompts;

        @Override
        public boolean available() {
            return available;
        }

        @Override
        public void authenticate(AppLock.Outcome outcome) {
            prompts++;
            pending = outcome;
        }
    }

    private static final class RecordingUi implements AppLock.Ui {
        final List<String> events = new ArrayList<>();

        @Override
        public void showUnlocked() {
            events.add("unlocked");
        }

        @Override
        public void openLogin() {
            events.add("login");
        }
    }

    private final MapStore store = new MapStore();
    private final FakeAuthenticator auth = new FakeAuthenticator();
    private final RecordingUi ui = new RecordingUi();
    private final AppLock lock = new AppLock(store, auth, ui);

    /** Locked after a background past the grace, as on a real resume. */
    private void lockAfterBackground() {
        lock.onBackgrounded(1_000);
        assertTrue(lock.shouldLockOnResume(1_000 + GRACE, GRACE, () -> true, () -> false));
        assertTrue(lock.lock());
    }

    private void assertStillLocked(String scenario) {
        assertTrue(scenario + ": lock must hold", lock.isLocked());
        assertEquals(scenario + ": unlock-required marker must persist", true, store.values.get("unlock_required"));
        assertEquals(scenario + ": background mark must persist", 1_000L, store.values.get("backgrounded_at"));
        assertTrue(scenario + ": no unlock or navigation", ui.events.isEmpty());
        assertTrue(scenario + ": screen stays secure", lock.requiresSecureWindow(true));
    }

    @Test
    public void unavailableAuthenticationNeverPromptsOrUnlocks() {
        lockAfterBackground();
        auth.available = false;
        lock.requestUnlock();
        lock.requestSwitchAccount();
        assertEquals(0, auth.prompts);
        assertStillLocked("unavailable");
    }

    @Test
    public void cancelledAuthenticationKeepsLock() {
        lockAfterBackground();
        lock.requestSwitchAccount();
        assertStillLocked("switch before callback");
        auth.pending.onError();
        assertStillLocked("switch cancelled");
        lock.requestUnlock();
        auth.pending.onError();
        assertStillLocked("unlock cancelled");
    }

    @Test
    public void failedAuthenticationKeepsLock() {
        lockAfterBackground();
        lock.requestSwitchAccount();
        auth.pending.onFailed();
        assertStillLocked("switch failed");
        lock.requestUnlock();
        auth.pending.onFailed();
        assertStillLocked("unlock failed");
    }

    @Test
    public void successfulUnlockClearsPersistedLockWithoutNavigation() {
        lockAfterBackground();
        lock.requestUnlock();
        assertStillLocked("unlock before callback");
        auth.pending.onSucceeded();
        assertFalse(lock.isLocked());
        assertEquals(false, store.values.get("unlock_required"));
        assertNull(store.values.get("backgrounded_at"));
        assertEquals(List.of("unlocked"), ui.events);
        assertFalse("unlocked and focused allows screenshots", lock.requiresSecureWindow(true));
        assertFalse("background mark is reset in memory too",
                lock.shouldLockOnResume(10_000_000, GRACE, () -> true, () -> false));
    }

    @Test
    public void successfulSwitchAccountUnlocksThenOpensLogin() {
        lockAfterBackground();
        lock.requestSwitchAccount();
        assertStillLocked("switch before callback");
        auth.pending.onSucceeded();
        assertFalse(lock.isLocked());
        assertEquals(false, store.values.get("unlock_required"));
        assertEquals(List.of("unlocked", "login"), ui.events);
    }

    @Test
    public void lockIsIdempotentAndPersisted() {
        assertTrue(lock.lock());
        assertEquals(true, store.values.get("unlock_required"));
        assertFalse("second lock changes nothing", lock.lock());
        assertTrue(lock.isLocked());
    }

    @Test
    public void windowIsSecureWhileLockedOrUnfocused() {
        assertFalse(lock.requiresSecureWindow(true));
        assertTrue(lock.requiresSecureWindow(false));
        lock.lock();
        assertTrue(lock.requiresSecureWindow(true));
    }

    @Test
    public void resumeWithinGraceClearsMarkWithoutConsultingSession() {
        lock.onBackgrounded(5_000);
        assertEquals(5_000L, store.values.get("backgrounded_at"));
        assertFalse(lock.shouldLockOnResume(5_000 + GRACE - 1, GRACE,
                () -> { throw new AssertionError("login state read within grace"); },
                () -> { throw new AssertionError("voice state read within grace"); }));
        assertNull(store.values.get("backgrounded_at"));
        assertFalse("mark cleared: a later resume does not lock",
                lock.shouldLockOnResume(5_000 + 10 * GRACE, GRACE, () -> true, () -> false));
    }

    @Test
    public void resumePastGraceLocksOnlyLoggedInWithoutConfirmedVoice() {
        lock.onBackgrounded(5_000);
        assertTrue(lock.shouldLockOnResume(5_000 + GRACE, GRACE, () -> true, () -> false));
        assertEquals("locking resume keeps the mark", 5_000L, store.values.get("backgrounded_at"));

        AppLock guest = new AppLock(store, auth, ui);
        guest.onBackgrounded(5_000);
        assertFalse(guest.shouldLockOnResume(5_000 + GRACE, GRACE, () -> false, () -> false));
        assertNull(store.values.get("backgrounded_at"));

        AppLock voice = new AppLock(store, auth, ui);
        voice.onBackgrounded(5_000);
        assertFalse(voice.shouldLockOnResume(5_000 + GRACE, GRACE, () -> true, () -> true));
    }

    @Test
    public void restoredBackgroundMarkLocksAfterRecreation() {
        AppLock recreated = new AppLock(store, auth, ui);
        recreated.restoreBackgroundedAt(10_000);
        assertTrue(recreated.shouldLockOnResume(71_000, GRACE, () -> true, () -> false));
        assertFalse("no mark, no lock",
                new AppLock(store, auth, ui).shouldLockOnResume(71_000, GRACE, () -> true, () -> false));
    }

    @Test
    public void coldEntryGate() {
        assertTrue("cold process with credentials locks",
                AppLock.shouldLockEntry(false, true, false, true, false, 0, 1_000, GRACE));
        assertFalse("cold guest process does not lock",
                AppLock.shouldLockEntry(false, true, false, false, false, 0, 1_000, GRACE));
        assertFalse("confirmed background voice is exempt on cold entry",
                AppLock.shouldLockEntry(false, true, true, true, true, 0, 1_000, GRACE));
        assertTrue("unresolved lock survives recreation even during voice",
                AppLock.shouldLockEntry(true, false, true, false, false, 0, 1_000, GRACE));
        assertTrue("warm recreation past the grace locks a logged-in user",
                AppLock.shouldLockEntry(false, false, false, false, true, 10_000, 70_000, GRACE));
        assertFalse("warm recreation within the grace stays unlocked",
                AppLock.shouldLockEntry(false, false, false, false, true, 10_000, 69_999, GRACE));
        assertFalse("a future background mark is ignored",
                AppLock.shouldLockEntry(false, false, false, false, true, 90_000, 70_000, GRACE));
    }

    @Test
    public void loggedInCookieHeader() {
        assertFalse(AppLock.isLoggedInCookieHeader(null));
        assertFalse("guest session cookie is not a login",
                AppLock.isLoggedInCookieHeader("session=abc; csrf=1"));
        assertTrue(AppLock.isLoggedInCookieHeader("session=abc; remember=tok"));
        assertTrue(AppLock.isLoggedInCookieHeader("enc_key=k"));
        assertTrue(AppLock.isLoggedInCookieHeader("remember-alice=tok"));
        assertTrue(AppLock.isLoggedInCookieHeader("csrf=1;enc_key-bob=k"));
        assertFalse("empty generic remember is not a login",
                AppLock.isLoggedInCookieHeader("remember=; enc_key="));
        assertFalse("unrelated prefix is not a login",
                AppLock.isLoggedInCookieHeader("remembered=1; enc_keys=2"));
    }
}
