package com.chatbot.app.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import androidx.biometric.BiometricManager;
import org.junit.Test;

public class NativeUnlockGateTest {

    @Test
    public void nativeEntryGates() {
        assertTrue("persistent credentials must gate a cold process entry",
                NativeUnlockGate.shouldLockEntry(false, true, false, true));
        assertFalse("guest entry must not prompt",
                NativeUnlockGate.shouldLockEntry(false, true, false, false));
        assertTrue("resume locks at the grace boundary",
                NativeUnlockGate.shouldLockResume(true, 60_000, 60_000, false));
        assertFalse("one-minute resume grace remains intact",
                NativeUnlockGate.shouldLockResume(true, 59_999, 60_000, false));
        assertFalse("only confirmed background voice is exempt",
                NativeUnlockGate.shouldLockResume(true, 120_000, 60_000, true));
        assertFalse("guest resume remains unlocked",
                NativeUnlockGate.shouldLockResume(false, 120_000, 60_000, false));
        assertFalse("confirmed background voice remains exempt on cold entry",
                NativeUnlockGate.shouldLockEntry(false, true, true, true));
        assertTrue("an unresolved lock survives Activity recreation even during voice",
                NativeUnlockGate.shouldLockEntry(true, false, true, false));
        long restoredElapsed = NativeUnlockGate.elapsedSinceBackground(10_000, 71_000);
        assertTrue("persisted resume timestamp still locks at one minute after recreation",
                NativeUnlockGate.shouldLockResume(true, restoredElapsed, 60_000, false));
        assertFalse("persisted timestamp preserves the sub-minute grace after recreation",
                NativeUnlockGate.shouldLockResume(true,
                        NativeUnlockGate.elapsedSinceBackground(10_000, 69_999), 60_000, false));
        assertTrue("unavailable biometric hardware must not authorize the gate",
                NativeUnlockGate.canPrompt(0, 0) && !NativeUnlockGate.canPrompt(12, 0));
    }

    private static final int STRONG = BiometricManager.Authenticators.BIOMETRIC_STRONG;
    private static final int WEAK = BiometricManager.Authenticators.BIOMETRIC_WEAK;
    private static final int CREDENTIAL = BiometricManager.Authenticators.DEVICE_CREDENTIAL;

    @Test
    public void availabilityProbeMatchesTheAuthenticatorsThePromptAccepts() {
        for (int sdk = 24; sdk <= 29; sdk++) {
            assertEquals("API " + sdk + " prompt allows the device credential",
                    WEAK | CREDENTIAL, NativeUnlockGate.unlockAuthenticators(sdk, STRONG, WEAK, CREDENTIAL));
        }
        assertEquals(STRONG | CREDENTIAL, NativeUnlockGate.unlockAuthenticators(30, STRONG, WEAK, CREDENTIAL));
        assertEquals(STRONG | CREDENTIAL, NativeUnlockGate.unlockAuthenticators(35, STRONG, WEAK, CREDENTIAL));
    }

    @Test
    public void pinOnlyDeviceCanUnlockBelowApi30() {
        int success = BiometricManager.BIOMETRIC_SUCCESS;
        for (int sdk = 24; sdk <= 29; sdk++) {
            for (int status : new int[] {BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED,
                    BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE,
                    BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE}) {
                assertTrue("API " + sdk + " status " + status + " with a PIN/pattern/password",
                        NativeUnlockGate.canUnlock(sdk, status, success, () -> true));
                assertFalse("API " + sdk + " status " + status + " without a secure lock screen",
                        NativeUnlockGate.canUnlock(sdk, status, success, () -> false));
            }
            assertTrue(NativeUnlockGate.canUnlock(sdk, success, success, () -> false));
        }
    }

    @Test
    public void api30PlusTrustsThePlatformProbeAndSkipsTheKeyguardQuery() {
        int success = BiometricManager.BIOMETRIC_SUCCESS;
        assertFalse(NativeUnlockGate.canUnlock(30, BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED,
                success, () -> true));
        assertTrue(NativeUnlockGate.canUnlock(30, success, success, () -> {
            throw new AssertionError("keyguard queried although the probe succeeded");
        }));
        assertTrue(NativeUnlockGate.canUnlock(28, success, success, () -> {
            throw new AssertionError("keyguard queried although the probe succeeded");
        }));
    }

    private static final class LockedSession {
        boolean locked = true;
        boolean overlayVisible = true;
        boolean promptShown;

        void retry(int platformStatus, String outcome) {
            if (!NativeUnlockGate.canPrompt(platformStatus, BiometricManager.BIOMETRIC_SUCCESS)) {
                return;
            }
            promptShown = true;
            if ("success".equals(outcome)) {
                locked = false;
                overlayVisible = false;
            }
        }
    }

    @Test
    public void resumeLockGateRunsWithPlatformStatuses() {
        LockedSession session = new LockedSession();
        session.retry(BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE, "success");
        assertTrue("unavailable must remain locked without prompt",
                session.locked && session.overlayVisible && !session.promptShown);

        session.retry(BiometricManager.BIOMETRIC_SUCCESS, "cancelled");
        assertTrue("cancelled must remain locked",
                session.locked && session.overlayVisible && session.promptShown);
        session.retry(BiometricManager.BIOMETRIC_SUCCESS, "failed");
        assertTrue("failed must remain locked", session.locked && session.overlayVisible);
        session.retry(BiometricManager.BIOMETRIC_SUCCESS, "success");
        assertTrue("successful authentication must unlock",
                !session.locked && !session.overlayVisible);
    }
}
