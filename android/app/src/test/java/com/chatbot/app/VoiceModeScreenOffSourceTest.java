package com.chatbot.app;

import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * Power-button lock backgrounds the Activity. Voice mode must keep the
 * microphone + JS loop alive with a microphone FGS, periodically re-resume the
 * WebView, and expose a lock-screen Stop that does not require unlocking.
 */
public class VoiceModeScreenOffSourceTest {
    private static final String AUDIO = "android/app/src/main/java/com/chatbot/app/audio/";
    private static final String SESSION = SourceFiles.read(AUDIO + "VoiceModeForegroundSession.java");
    private static final String NOTIFICATION = SourceFiles.read(AUDIO + "VoiceModeNotification.java");
    private static final String SERVICE = SourceFiles.read(AUDIO + "VoiceModeForegroundService.java");
    private static final String RECEIVER = SourceFiles.read(AUDIO + "VoiceModeStopReceiver.java");
    private static final String COORDINATOR = SourceFiles.read(AUDIO + "VoiceModeSessionCoordinator.java");
    private static final String HOOKS = SourceFiles.read(AUDIO + "VoiceModeNativeHooks.java");
    private static final String PLUGIN =
            SourceFiles.read("android/app/src/main/java/com/chatbot/app/NativeMic/NativeMicPlugin.java");
    private static final String ACTIVITY =
            SourceFiles.read("android/app/src/main/java/com/chatbot/app/MainActivity.java");
    private static final String LOGGER =
            SourceFiles.read("android/app/src/main/java/com/chatbot/app/util/FileLogger.java");
    private static final String MANIFEST = SourceFiles.read("android/app/src/main/AndroidManifest.xml");

    @Test
    public void voiceModeSurvivesScreenOffWithLockScreenStop() {
        assertTrue(
                "manifest must declare an unexported microphone FGS and Stop receiver",
                MANIFEST.contains("FOREGROUND_SERVICE_MICROPHONE")
                        && MANIFEST.contains("VoiceModeForegroundService")
                        && MANIFEST.contains("foregroundServiceType=\"microphone\"")
                        && !MANIFEST.contains("mediaPlayback")
                        && MANIFEST.contains("VoiceModeStopReceiver")
                        && MANIFEST.contains("android:exported=\"false\""));
        assertTrue(
                "Android 13+ hides FGS notices from the shade and keyguard without POST_NOTIFICATIONS",
                MANIFEST.contains("POST_NOTIFICATIONS"));
        assertTrue(
                "fake MediaSession is stolen into the media player and dropped on GrapheneOS/AOSP without real USAGE_MEDIA",
                !MANIFEST.contains("mediaPlayback")
                        && !SERVICE.contains("FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK")
                        && !SERVICE.contains("MediaSession")
                        && !NOTIFICATION.contains("setMediaSession"));
        assertTrue(
                "lock-screen bar is CallStyle hangup (Stop), not the media player",
                NOTIFICATION.contains("CallStyle")
                        && NOTIFICATION.contains("forOngoingCall")
                        && NOTIFICATION.contains("CATEGORY_CALL")
                        && NOTIFICATION.contains("voice_mode_call"));
        assertTrue(
                "enterVoiceRoute must prompt POST_NOTIFICATIONS on API 33+ before posting the FGS notice",
                PLUGIN.contains("POST_NOTIFICATIONS")
                        && PLUGIN.contains("requestPermissionForAlias")
                        && PLUGIN.contains("TIRAMISU"));
        assertTrue(
                "FGS must follow the voice-mode session, not TTS start/stop",
                SESSION.contains("startForeground")
                        && SESSION.contains("stopForeground")
                        && COORDINATOR.contains("foreground.enter")
                        && COORDINATOR.contains("foreground.exit")
                        && PLUGIN.contains("sessionCoordinator.enterVoiceSession")
                        && PLUGIN.contains("sessionCoordinator.exitVoiceSession")
                        && PLUGIN.contains("enterVoiceRoute")
                        && PLUGIN.contains("exitVoiceRoute"));
        assertTrue(
                "FGS must hold a CPU wake lock and start as microphone type",
                SERVICE.contains("PARTIAL_WAKE_LOCK")
                        && SERVICE.contains("startForeground")
                        && SERVICE.contains("FOREGROUND_SERVICE_TYPE_MICROPHONE"));
        assertTrue(
                "lock-screen Stop must be a public HIGH ongoing notice with a broadcast action",
                NOTIFICATION.contains("VISIBILITY_PUBLIC")
                        && NOTIFICATION.contains("setOngoing(true)")
                        && NOTIFICATION.contains("ACTION_STOP")
                        && NOTIFICATION.contains("IMPORTANCE_HIGH")
                        && NOTIFICATION.contains("voice_mode_call")
                        && NOTIFICATION.contains("getBroadcast")
                        && !NOTIFICATION.contains("getActivity"));
        assertTrue(
                "Stop receiver must tear down voice mode without unlocking",
                RECEIVER.contains("requestStop") || RECEIVER.contains("stopFromNotification"));
        assertTrue(
                "notification Stop must ask JS to stopVoiceMode and tear down native audio",
                PLUGIN.contains("stopFromNotification")
                        && PLUGIN.contains("voiceModeStopRequested")
                        && COORDINATOR.contains("stopVoiceMode"));
        assertTrue(
                "queued native PCM from before notification Stop must be discarded",
                PLUGIN.contains("recordingGeneration")
                        && PLUGIN.contains("generation != recordingGeneration.get()"));
        assertTrue(
                "screen-off must keep the WebView JS loop running while the FGS is held",
                ACTIVITY.contains("keepVoiceWebViewRunning")
                        && ACTIVITY.contains("resumeTimers")
                        && ACTIVITY.contains("RENDERER_PRIORITY_IMPORTANT")
                        && ACTIVITY.contains("onPause")
                        && ACTIVITY.contains("VoiceModeForegroundSession.get().isActive()"));
        assertTrue(
                "voice mode must disable hidden-WebView throttling after the Activity backgrounds",
                ACTIVITY.contains("dispatchWindowVisibilityChanged") && ACTIVITY.contains("View.VISIBLE"));
        assertTrue(
                "Capacitor must use its legacy bridge because Vanadium throttles WebMessage callbacks in background",
                ACTIVITY.contains("CapConfig.loadDefault") && ACTIVITY.contains("setUseLegacyBridge(true)"));
        String pause = JavaMethodBodies.require(
                ACTIVITY, "public void onPause()", "MainActivity.onPause() must be declared");
        int superPause = JavaMethodBodies.indexOf(
                pause, "super.onPause()", "onPause must preserve the normal Activity lifecycle");
        int keepAfterPause = JavaMethodBodies.indexOf(
                pause, "keepVoiceWebViewRunning()", "onPause must refresh the active voice-mode WebView");
        assertTrue(
                "voice mode must preserve BridgeActivity.onPause lifecycle ordering", superPause < keepAfterPause);
        assertTrue(
                "FGS must periodically re-resume the WebView; one-shot onPause freezes after a few minutes",
                SERVICE.contains("postDelayed")
                        && SERVICE.contains("keepWebViewAlive")
                        && HOOKS.contains("keepWebViewAlive")
                        && PLUGIN.contains("setKeepAliveHandler")
                        && (ACTIVITY.contains("getBridge().eval") || PLUGIN.contains("getBridge().eval")));
        assertTrue(
                "GrapheneOS/AOSP Doze still sleeps Optimized apps after a couple of minutes; prompt Unrestricted",
                MANIFEST.contains("REQUEST_IGNORE_BATTERY_OPTIMIZATIONS")
                        && PLUGIN.contains("isIgnoringBatteryOptimizations")
                        && PLUGIN.contains("ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"));
        assertTrue(
                "hold a network request and resume only the WebView without re-entering Capacitor lifecycle",
                SERVICE.contains("requestNetwork")
                        && SERVICE.contains("NET_CAPABILITY_INTERNET")
                        && ACTIVITY.contains("webView.onResume()")
                        && ACTIVITY.contains("webView.resumeTimers()")
                        && !ACTIVITY.contains("getBridge().onResume()")
                        && !ACTIVITY.contains("fireStatusChange(true)"));
    }

    /**
     * The screen-off FGS and file logger must survive process kills, missing
     * permissions, and uninitialized state.
     */
    @Test
    public void voiceModeForegroundServiceAndLoggerRobustness() {
        assertTrue(
                "manifest must declare CHANGE_NETWORK_STATE for ConnectivityManager.requestNetwork",
                MANIFEST.contains("android.permission.CHANGE_NETWORK_STATE"));
        assertTrue(
                "FileLogger must null-check logFile before attempting to construct FileWriter",
                LOGGER.contains("logFile == null") || LOGGER.contains("logFile != null"));
        assertTrue(
                "FileLogger must catch Throwable/Exception so disk logging never crashes callers",
                LOGGER.contains("catch (Throwable") || LOGGER.contains("catch (Exception"));
        assertTrue(
                "FileLogger must fall back to internal storage if getExternalFilesDir is null",
                LOGGER.contains("getFilesDir()"));
        assertTrue(
                "VoiceModeForegroundService.onStartCommand must check for null intent on process restart",
                SERVICE.contains("intent == null"));
        assertTrue(
                "VoiceModeForegroundService must be START_NOT_STICKY so dead sessions are not auto-resurrected",
                SERVICE.contains("START_NOT_STICKY") && !SERVICE.contains("START_STICKY"));
        assertTrue(
                "VoiceModeForegroundService must initialize FileLogger in onCreate",
                SERVICE.contains("FileLogger.init"));
    }
}
