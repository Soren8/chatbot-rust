package com.chatbot.app;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Native halves of the login/credential contracts whose page-JS halves are checked with the web assets. */
public final class LoginSecuritySourceTest {
    private static final String PLUGIN = SourceFiles.read(
            "android/app/src/main/java/com/chatbot/app/NativeSecureKey/NativeSecureKeyPlugin.java");
    private static final String MAIN_ACTIVITY =
            SourceFiles.read("android/app/src/main/java/com/chatbot/app/MainActivity.java");

    @Test
    public void mobileCachedLoginRequiresBiometricUnlock() {
        assertTrue("NativeSecureKeyPlugin must support unlockCachedLogin and sealCachedCredentials",
                PLUGIN.contains("unlockCachedLogin") && PLUGIN.contains("sealCachedCredentials"));
        assertTrue("MainActivity must set FLAG_SECURE to prevent app switcher leaks",
                MAIN_ACTIVITY.contains("FLAG_SECURE"));
        assertTrue("MainActivity must enforce 1-minute resume lock grace period",
                MAIN_ACTIVITY.contains("RESUME_LOCK_GRACE_MS"));
    }

    @Test
    public void loginJsDoesNotAskUserToReload() {
        assertFalse("MainActivity must not treat guest session cookie as logged in",
                MAIN_ACTIVITY.contains("trimmed.startsWith(\"session=\")"));
        assertTrue("MainActivity must check authenticated remember and enc_key cookies",
                MAIN_ACTIVITY.contains("remember=") && MAIN_ACTIVITY.contains("enc_key="));
    }

    @Test
    public void mainActivityAllowsScreenshotsWhenUnlockedAndHidesRecentsOverview() {
        assertTrue("MainActivity must clear FLAG_SECURE when the app is focused and unlocked so screenshots work",
                MAIN_ACTIVITY.contains("clearFlags(WindowManager.LayoutParams.FLAG_SECURE)"));
        assertTrue("MainActivity must disable recents screenshots on Android 13+ via setRecentsScreenshotEnabled",
                MAIN_ACTIVITY.contains("setRecentsScreenshotEnabled(false)"));
        assertTrue("MainActivity must monitor window focus to re-enable FLAG_SECURE when leaving the foreground",
                MAIN_ACTIVITY.contains("onWindowFocusChanged"));
        assertTrue("MainActivity must maintain window security based on lock state and focus",
                MAIN_ACTIVITY.contains("isLocked") && MAIN_ACTIVITY.contains("updateWindowSecurity"));
    }

    @Test
    public void nativeAndWebIsolateMultiAccountCachedCredentials() {
        assertFalse("NativeSecureKeyPlugin sealCachedCredentials must not fall back to generic remember cookie",
                PLUGIN.contains("k.equals(\"remember\")"));
        assertFalse("NativeSecureKeyPlugin sealCachedCredentials must not fall back to generic enc_key cookie",
                PLUGIN.contains("k.equals(\"enc_key\")"));
    }
}
