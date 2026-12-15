package com.chatbot.app.util;

import java.util.function.BooleanSupplier;

/**
 * Native session lock state for {@code MainActivity}: cold-entry and resume
 * gates, the persisted lock markers, window-security decision and the
 * overlay's Unlock / Switch Account flow. The Activity supplies the platform
 * boundaries (preferences, biometric prompt, views) through the interfaces
 * below and keeps only Android calls.
 *
 * <p>Pure Java (no Android imports); see {@code AppLockTest}.
 */
public final class AppLock {
    /** Persisted lock markers; survives Activity recreation and process death. */
    public interface Store {
        /** Persist that a native unlock is required. */
        void saveLocked();

        /** Persist a resolved lock: clear the background mark and the unlock-required flag. */
        void saveUnlocked();

        void saveBackgroundedAt(long elapsedRealtime);

        void clearBackgroundedAt();
    }

    /** Result of one platform authentication attempt. */
    public interface Outcome {
        void onSucceeded();

        /** Cancelled or errored; the lock stays. */
        void onError();

        /** One rejected attempt; the lock stays. */
        void onFailed();
    }

    /** Platform biometric / device-credential prompt. */
    public interface Authenticator {
        /** False when the platform cannot authenticate (no hardware, none enrolled). */
        boolean available();

        void authenticate(Outcome outcome);
    }

    /** View effects of an authenticated unlock. */
    public interface Ui {
        void showUnlocked();

        void openLogin();
    }

    private final Store store;
    private final Authenticator authenticator;
    private final Ui ui;
    private boolean locked;
    private long backgroundedAt;

    public AppLock(Store store, Authenticator authenticator, Ui ui) {
        this.store = store;
        this.authenticator = authenticator;
        this.ui = ui;
    }

    /**
     * Cold-entry gate: a prior unresolved lock, a cold process holding
     * credentials, or a restored background age past the grace locks before
     * any page renders. Only confirmed background voice is exempt.
     */
    public static boolean shouldLockEntry(boolean previouslyLocked, boolean coldProcess,
            boolean confirmedBackgroundVoice, boolean hasCredentialState, boolean loggedIn,
            long persistedBackgroundAt, long now, long graceMs) {
        long restoredAge = NativeUnlockGate.elapsedSinceBackground(persistedBackgroundAt, now);
        boolean resumeMustLock = NativeUnlockGate.shouldLockResume(loggedIn,
                restoredAge, graceMs, confirmedBackgroundVoice);
        return NativeUnlockGate.shouldLockEntry(previouslyLocked, coldProcess,
                confirmedBackgroundVoice, hasCredentialState) || resumeMustLock;
    }

    /**
     * Authenticated user from the jar's cookie header: a non-empty generic
     * {@code remember} / {@code enc_key} cookie or any per-account
     * {@code remember-*} / {@code enc_key-*} cookie. A guest {@code session}
     * cookie alone is not a login.
     */
    public static boolean isLoggedInCookieHeader(String cookieHeader) {
        if (cookieHeader == null) {
            return false;
        }
        for (String part : cookieHeader.split(";")) {
            String trimmed = part.trim();
            if ((trimmed.startsWith("remember=") && trimmed.length() > "remember=".length())
                    || trimmed.startsWith("remember-")
                    || (trimmed.startsWith("enc_key=") && trimmed.length() > "enc_key=".length())
                    || trimmed.startsWith("enc_key-")) {
                return true;
            }
        }
        return false;
    }

    public boolean isLocked() {
        return locked;
    }

    /** Background mark restored from the store on Activity creation. */
    public void restoreBackgroundedAt(long elapsedRealtime) {
        backgroundedAt = elapsedRealtime;
    }

    public void onBackgrounded(long now) {
        backgroundedAt = now;
        store.saveBackgroundedAt(now);
    }

    /**
     * Resume gate. True when the caller must lock. Within the grace (or for a
     * guest or confirmed background voice) the background mark is cleared.
     * The suppliers are only consulted once the grace has elapsed.
     */
    public boolean shouldLockOnResume(long now, long graceMs, BooleanSupplier loggedIn,
            BooleanSupplier confirmedBackgroundVoice) {
        if (backgroundedAt <= 0) {
            return false;
        }
        long elapsed = NativeUnlockGate.elapsedSinceBackground(backgroundedAt, now);
        if (elapsed >= graceMs && NativeUnlockGate.shouldLockResume(loggedIn.getAsBoolean(),
                elapsed, graceMs, confirmedBackgroundVoice.getAsBoolean())) {
            return true;
        }
        backgroundedAt = 0;
        store.clearBackgroundedAt();
        return false;
    }

    /** Enter the locked state. False when already locked (nothing changes). */
    public boolean lock() {
        if (locked) {
            return false;
        }
        locked = true;
        store.saveLocked();
        return true;
    }

    /** Screenshots and recents previews are blocked while locked or unfocused. */
    public boolean requiresSecureWindow(boolean hasFocus) {
        return locked || !hasFocus;
    }

    /** Overlay Unlock: dismisses only after a successful authentication. */
    public void requestUnlock() {
        authenticate(false);
    }

    /** Overlay Switch Account: authenticates, unlocks, then opens the login page. */
    public void requestSwitchAccount() {
        authenticate(true);
    }

    private void authenticate(final boolean switchAccount) {
        if (!authenticator.available()) {
            return;
        }
        authenticator.authenticate(new Outcome() {
            @Override
            public void onSucceeded() {
                unlock();
                if (switchAccount) {
                    ui.openLogin();
                }
            }

            @Override
            public void onError() {
            }

            @Override
            public void onFailed() {
            }
        });
    }

    private void unlock() {
        locked = false;
        backgroundedAt = 0;
        store.saveUnlocked();
        ui.showUnlocked();
    }
}
