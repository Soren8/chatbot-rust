package com.chatbot.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * Structural wiring for the native side of the server-selection entry. Source
 * checks only, not runtime or pixel assertions; visual appearance still needs
 * on-device review.
 */
public final class ServerSettingsEntrySourceTest {
    private static final String MAIN_ACTIVITY =
            SourceFiles.read("android/app/src/main/java/com/chatbot/app/MainActivity.java");
    private static final String SERVER_SETTINGS_ACTIVITY =
            SourceFiles.read("android/app/src/main/java/com/chatbot/app/ServerSettingsActivity.java");
    private static final String SERVER_UI_STYLE =
            SourceFiles.read("android/app/src/main/java/com/chatbot/app/util/ServerUiStyle.java");
    private static final String PLUGIN =
            SourceFiles.read("android/app/src/main/java/com/chatbot/app/ServerSettingsPlugin.java");
    private static final String MANIFEST = SourceFiles.read("android/app/src/main/AndroidManifest.xml");

    /** Fixed-size window around the first occurrence of a marker. */
    private static String windowAround(String hay, String needle, int before, int after) {
        int pos = hay.indexOf(needle);
        if (pos < 0) {
            throw new AssertionError("marker missing: " + needle);
        }
        int start = Math.max(0, pos - before);
        int end = Math.min(hay.length(), pos + needle.length() + after);
        return hay.substring(start, end);
    }

    private static int count(String hay, String needle) {
        int count = 0;
        for (int i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + needle.length())) {
            count++;
        }
        return count;
    }

    /**
     * Native entry points exist only where no app page can host the web card:
     * the offline overlay and the proxy's sign-in pages.
     */
    @Test
    public void noFloatingGearOverlapsWebContent() {
        assertEquals("MainActivity wires two native call sites (offline overlay, proxy pages); web goes via the bridge",
                3, count(MAIN_ACTIVITY, "openServerSettings"));
        String proxyButton = SourceFiles.between(MAIN_ACTIVITY,
                "private void updateProxyServerButton() {",
                "private Button ensureProxyServerButton() {");
        assertTrue("the native Change server button shows only on the proxy's own pages",
                proxyButton.contains("boolean show = onProxyPage && !isLocked && !offlineShown;"));
    }

    @Test
    public void serverBridgePreservesResultRecreateSemantics() {
        String openWiring = windowAround(PLUGIN, "open", 400, 400);
        assertTrue("plugin open wires delegation to MainActivity",
                openWiring.contains("MainActivity") && openWiring.contains("openServerSettings"));
        String registerWiring = windowAround(MAIN_ACTIVITY, "ServerSettingsPlugin", 200, 100);
        assertTrue("MainActivity wires the ServerSettings bridge registration",
                registerWiring.contains("registerPlugin"));
        String resultWiring = windowAround(MAIN_ACTIVITY, "onActivityResult", 200, 1200);
        for (String marker : new String[] {"SETTINGS_REQUEST", "RESULT_OK", "recreate()", "onServerSelectionChanged"}) {
            assertTrue("result handler wiring must keep " + marker, resultWiring.contains(marker));
        }
        String resolveWiring = windowAround(MAIN_ACTIVITY, "resolveServerUrl", 200, 400);
        assertTrue("origin wiring stays flavor-resource plus persisted override via the shared store",
                resolveWiring.contains("ServerUrlSettingStore.selected(")
                        && resolveWiring.contains("ServerUrlSettingStore.flavorDefault("));
        String lockWiring = windowAround(MAIN_ACTIVITY, "private void checkResumeLock", 100, 800);
        assertTrue("resume-lock wiring keeps its grace period", lockWiring.contains("RESUME_LOCK_GRACE_MS"));
        String secureWiring = windowAround(MAIN_ACTIVITY, "private void updateWindowSecurity", 100, 600);
        assertTrue("window-security wiring keeps its lock flag", secureWiring.contains("FLAG_SECURE"));
        String offlineWiring = windowAround(MAIN_ACTIVITY, "ensureOfflineOverlay", 100, 5000);
        assertTrue("offline wiring keeps its Change-server entry", offlineWiring.contains("Change server"));
    }

    /** Shared helper plus card/field/button wiring matching the login card tokens. */
    @Test
    public void serverSettingsActivityMatchesDarkTheme() {
        assertTrue("shared helper wires the login bg-dark/light/border/primary tokens",
                SERVER_UI_STYLE.contains("0xFF212529")
                        && SERVER_UI_STYLE.contains("0xFFF8F9FA")
                        && SERVER_UI_STYLE.contains("0xFF6C757D")
                        && SERVER_UI_STYLE.contains("0xFF0D6EFD"));
        String helperButtons = windowAround(SERVER_UI_STYLE, "stylePrimaryButton", 100, 800);
        assertTrue("shared buttons wire sentence-case 16sp",
                helperButtons.contains("setAllCaps(false)") && helperButtons.contains("setTextSize(16"));
        assertTrue("shared buttons wire touch ripple", SERVER_UI_STYLE.contains("RippleDrawable"));
        assertTrue("shared helper wires a dimmed disabled state",
                SERVER_UI_STYLE.contains("setAlpha") && SERVER_UI_STYLE.contains("setEnabled"));
        assertTrue("shared helper wires dark system bars",
                SERVER_UI_STYLE.contains("setStatusBarColor") && SERVER_UI_STYLE.contains("setNavigationBarColor"));
        String activityWiring = windowAround(SERVER_SETTINGS_ACTIVITY, "onCreate", 200, 5000);
        assertTrue("settings screen wires the shared card and field",
                activityWiring.contains("ServerUiStyle.cardBackground")
                        && activityWiring.contains("ServerUiStyle.styleField"));
        assertTrue("settings screen wires primary Apply plus outlined Reset/Cancel",
                activityWiring.contains("ServerUiStyle.stylePrimaryButton")
                        && activityWiring.contains("ServerUiStyle.styleOutlineButton"));
        assertTrue("settings input wires URL keyboard", activityWiring.contains("TYPE_TEXT_VARIATION_URI"));
        assertTrue("settings screen wires a scrollable max-width card",
                activityWiring.contains("ScrollView") && activityWiring.contains("420"));
        String manifestBlock = windowAround(MANIFEST, "ServerSettingsActivity", 300, 300);
        assertTrue("settings activity wires no light action bar", manifestBlock.contains("NoActionBar"));
        assertTrue("settings activity wires keyboard resize for small screens", manifestBlock.contains("adjustResize"));
        String offlineWiring = windowAround(MAIN_ACTIVITY, "ensureOfflineOverlay", 100, 5000);
        assertTrue("offline overlay wires the same shared card/buttons",
                offlineWiring.contains("ServerUiStyle.cardBackground")
                        && offlineWiring.contains("ServerUiStyle.stylePrimaryButton")
                        && offlineWiring.contains("ServerUiStyle.styleOutlineButton"));
    }
}
