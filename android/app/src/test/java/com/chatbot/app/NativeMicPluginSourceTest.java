package com.chatbot.app;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class NativeMicPluginSourceTest {
    private static final String PLUGIN =
            SourceFiles.read("android/app/src/main/java/com/chatbot/app/NativeMic/NativeMicPlugin.java");
    private static final String COORDINATOR =
            SourceFiles.read("android/app/src/main/java/com/chatbot/app/audio/VoiceModeSessionCoordinator.java");
    private static final String KEEP_AWAKE =
            SourceFiles.read("android/app/src/main/java/com/chatbot/app/audio/VoiceSessionKeepAwake.java");
    private static final String MANIFEST = SourceFiles.read("android/app/src/main/AndroidManifest.xml");

    /**
     * Capacitor @CapacitorPlugin never delivers handleRequestPermissionsResult,
     * so voice mode must prompt for RECORD_AUDIO through permission callbacks.
     */
    @Test
    public void voiceModeRequestsMicrophonePermissionLikePushToTalk() {
        assertTrue(
                "NativeMic must use Capacitor permission callbacks; @CapacitorPlugin does not invoke handleRequestPermissionsResult",
                PLUGIN.contains("requestPermissionForAlias")
                        && PLUGIN.contains("@PermissionCallback")
                        && PLUGIN.contains("RECORD_AUDIO")
                        && PLUGIN.contains("startAfterPermission"));
        assertTrue(
                "do not use the dead ActivityCompat + handleRequestPermissionsResult path",
                !PLUGIN.contains("handleRequestPermissionsResult")
                        && !PLUGIN.contains("ActivityCompat.requestPermissions"));
        assertTrue(
                "NativeMic.start must prompt when RECORD_AUDIO is missing, not only reject",
                PLUGIN.contains("if (!hasMicPermission())") && PLUGIN.contains("startAfterPermission"));
    }

    @Test
    public void nativeMicStartReusesOrRestartsInsteadOfRejectingAlreadyRecording() {
        assertFalse(
                "NativeMic.start must not reject when Capacitor reload leaves the plugin recording",
                PLUGIN.contains("Already recording"));
        assertTrue("start() should still track an active AudioRecord session", PLUGIN.contains("isRecording"));
    }

    @Test
    public void nativeMicRestartStopsTheOwnedRecorderBeforeJoining() {
        String stop = JavaMethodBodies.require(
                PLUGIN, "private void stopRecording()", "NativeMic.stopRecording() must be declared");
        int stopRecorder = JavaMethodBodies.indexOf(stop, "recording.stop()", "stop must interrupt the recorder read");
        int joinThread = JavaMethodBodies.indexOf(stop, "worker.join", "stop must wait for the recording thread");
        assertTrue(
                "AudioRecord.stop() must happen before join so a blocked read cannot outlive a restart",
                stopRecorder < joinThread);
        assertTrue(
                "the capture worker must own one recorder instance and never read a replacement session",
                PLUGIN.contains("final AudioRecord recording")
                        && PLUGIN.contains("recording.read(")
                        && PLUGIN.contains("audioRecord == recording"));
    }

    /**
     * Handheld voice mode must use the VoIP/speakerphone full-duplex path.
     * VOICE_RECOGNITION + USAGE_MEDIA keeps the close-talk mic.
     */
    @Test
    public void handheldVoiceModeUsesSpeakerphoneCommunicationPath() {
        assertTrue(
                "AudioRecord must use VOICE_COMMUNICATION (VoIP/speakerphone mic + AEC)",
                PLUGIN.contains("VOICE_COMMUNICATION"));
        assertFalse(
                "VOICE_RECOGNITION is the close-talk recognizer path; do not use it for voice mode",
                PLUGIN.contains("VOICE_RECOGNITION"));
        assertTrue(
                "speakerphone routing must be a session-held NativeMic plugin API",
                PLUGIN.contains("enterVoiceRoute") && PLUGIN.contains("exitVoiceRoute"));
        assertTrue(
                "setMode/setSpeakerphoneOn require MODIFY_AUDIO_SETTINGS",
                MANIFEST.contains("MODIFY_AUDIO_SETTINGS"));
    }

    /** Auto screen sleep pauses the Activity; hold FLAG_KEEP_SCREEN_ON for the voice session. */
    @Test
    public void voiceModeHoldsScreenAwakeForTheSession() {
        assertTrue(
                "voice session must hold FLAG_KEEP_SCREEN_ON so auto screen sleep cannot kill VAD",
                KEEP_AWAKE.contains("setKeepScreenOn") && PLUGIN.contains("FLAG_KEEP_SCREEN_ON"));
        assertTrue(
                "keep-awake must follow the voice-mode session, not TTS start/stop",
                COORDINATOR.contains("keepAwake.enter")
                        && COORDINATOR.contains("keepAwake.exit")
                        && PLUGIN.contains("sessionCoordinator.enterVoiceSession")
                        && PLUGIN.contains("sessionCoordinator.exitVoiceSession")
                        && PLUGIN.contains("enterVoiceRoute")
                        && PLUGIN.contains("exitVoiceRoute"));
    }

    /** An answered call takes MODE_IN_CALL; voice mode must yield mic, TTS, and route. */
    @Test
    public void voiceModePausesDuringPhoneCall() {
        assertTrue(
                "native must watch MODE_IN_CALL and yield the voice-mode session",
                PLUGIN.contains("MODE_IN_CALL")
                        && PLUGIN.contains("pauseForPhoneCall")
                        && PLUGIN.contains("resumeAfterPhoneCall")
                        && PLUGIN.contains("addOnModeChangedListener"));
        assertTrue(
                "a phone call must stop TTS, release the mic, and drop MODE_IN_COMMUNICATION",
                COORDINATOR.contains("stopPlayback")
                        && COORDINATOR.contains("stopCapture")
                        && COORDINATOR.contains("route.exit")
                        && PLUGIN.contains("sessionCoordinator.pauseForPhoneCall"));
    }

    @Test
    public void voiceModeLeavesBluetoothRouteAlone() {
        assertTrue(
                "NativeMic must inspect current Bluetooth outputs before enterVoiceRoute",
                PLUGIN.contains("hasBluetoothAudio")
                        && PLUGIN.contains("GET_DEVICES_OUTPUTS")
                        && PLUGIN.contains("isBluetoothA2dpOn"));
    }
}
