package com.chatbot.app.util;

import java.util.function.BooleanSupplier;

/** Pure decision over the platform biometric availability result. */
public final class NativeUnlockGate {
    private NativeUnlockGate() {}

    public static boolean canPrompt(int result, int success) {
        return result == success;
    }

    /** Authenticators to probe on {@code sdkInt}, matching what the unlock prompt accepts there. */
    public static int unlockAuthenticators(int sdkInt, int strong, int weak, int deviceCredential) {
        return sdkInt >= 30 ? strong | deviceCredential : weak | deviceCredential;
    }

    /**
     * Whether the unlock prompt can complete. Below API 30 the prompt accepts
     * the device credential, so a secure lock screen suffices there.
     */
    public static boolean canUnlock(int sdkInt, int result, int success,
            BooleanSupplier deviceSecure) {
        return canPrompt(result, success) || (sdkInt < 30 && deviceSecure.getAsBoolean());
    }

    /** A prior unresolved lock survives Activity recreation, regardless of resume grace. */
    public static boolean shouldLockEntry(boolean previouslyLocked, boolean coldProcess,
            boolean confirmedBackgroundVoice, boolean hasCredentialState) {
        return previouslyLocked
                || (coldProcess && !confirmedBackgroundVoice && hasCredentialState);
    }

    /** Ignore an absent/future elapsed-realtime mark; otherwise compute safe resume age. */
    public static long elapsedSinceBackground(long backgroundedAt, long now) {
        if (backgroundedAt <= 0 || now <= backgroundedAt) return 0;
        return now - backgroundedAt;
    }

    /** Preserve the short same-process resume grace and only exempt confirmed voice. */
    public static boolean shouldLockResume(boolean loggedIn, long elapsedMs,
            long graceMs, boolean confirmedBackgroundVoice) {
        return loggedIn && elapsedMs >= graceMs && !confirmedBackgroundVoice;
    }
}
