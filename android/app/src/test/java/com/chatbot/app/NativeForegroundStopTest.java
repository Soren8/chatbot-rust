package com.chatbot.app;

import java.util.Collections;
import org.junit.Test;

/**
 * Foreground stop honesty through the real production adapter: the real
 * foreground session, service, coordinator and route units compile with
 * minimal fake platform stubs. The harness drives platform
 * throw/fail/already-stopped/success, destroy and stale-stop-vs-newer through
 * the actual service stop path; a pure boolean fake backend would hide a
 * fabricated success.
 */
public final class NativeForegroundStopTest {
    private static final String AUDIO = "android/app/src/main/java/com/chatbot/app/audio/";
    private static final String HARNESS = "android/app/src/test/resources/foreground_stop/";

    @Test
    public void foregroundStopReportsHonestOutcomeWithGenerationGuard() {
        ForkedJavaHarness.run("VoiceModeForegroundStopTest", Collections.emptyList(), Collections.emptyMap(),
                AUDIO + "VoiceModeForegroundSession.java",
                AUDIO + "VoiceModeForegroundService.java",
                AUDIO + "VoiceModeNativeHooks.java",
                AUDIO + "VoiceModeSessionCoordinator.java",
                AUDIO + "VoiceAudioRoute.java",
                AUDIO + "VoiceSessionKeepAwake.java",
                HARNESS + "Context.java",
                HARNESS + "Intent.java",
                HARNESS + "ServiceInfo.java",
                HARNESS + "Service.java",
                HARNESS + "Build.java",
                HARNESS + "Handler.java",
                HARNESS + "Looper.java",
                HARNESS + "IBinder.java",
                HARNESS + "PowerManager.java",
                HARNESS + "ConnectivityManager.java",
                HARNESS + "NetworkRequest.java",
                HARNESS + "NetworkCapabilities.java",
                HARNESS + "AudioManager.java",
                HARNESS + "AudioDeviceInfo.java",
                HARNESS + "FileLogger.java",
                HARNESS + "VoiceModeNotification.java",
                HARNESS + "VoiceModeForegroundStopTest.java");
    }
}
