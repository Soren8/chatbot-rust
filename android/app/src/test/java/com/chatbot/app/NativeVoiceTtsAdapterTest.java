package com.chatbot.app;

import static org.junit.Assert.assertTrue;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.Test;

/**
 * The native TTS playback adapter must build matching attributes from actual
 * route ownership: communication without a legacy override in voice mode,
 * media with the music mapping standalone, with track recreation on usage
 * change and no stream writes.
 *
 * <p>Exercises the real adapter: {@code requestAudioFocus} and
 * {@code ensureTrackPlaying} are extracted verbatim from NativeVoiceTtsPlugin
 * and compiled with fake platform leaves plus the real policy. Only the
 * environment queries (route/headset/speaker/context) are injected flags.
 */
public final class NativeVoiceTtsAdapterTest {
    private static final String HARNESS = "android/app/src/test/resources/tts_adapter/";

    @Test
    public void voiceTtsPlatformAdapterBuildsMatchingAttributes() {
        String plugin = SourceFiles.read(
                "android/app/src/main/java/com/chatbot/app/NativeVoiceTts/NativeVoiceTtsPlugin.java");
        String focusBody = JavaMethodBodies.require(plugin,
                "private void requestAudioFocus(boolean inCommunication)",
                "real requestAudioFocus(boolean) must be present");
        String trackBody = JavaMethodBodies.require(plugin,
                "private AudioTrack ensureTrackPlaying(int sampleRate, long generation)",
                "real ensureTrackPlaying must be present");
        assertTrue("extracted focus adapter must select matching usage via the owned policy",
                focusBody.contains("TtsAudioPolicy.playbackUsage")
                        && focusBody.contains("TtsAudioPolicy.shouldRefreshFocus"));
        assertTrue("extracted track adapter must delegate usage/recreate/legacy/device to the owned policy",
                trackBody.contains("TtsAudioPolicy.playbackUsage")
                        && trackBody.contains("TtsAudioPolicy.shouldRecreateTrack")
                        && trackBody.contains("TtsAudioPolicy.useLegacyMusicStream")
                        && trackBody.contains("TtsAudioPolicy.preferBuiltInSpeaker"));

        String adapter = "import android.content.Context;\n"
                + "import android.media.AudioAttributes;\n"
                + "import android.media.AudioDeviceInfo;\n"
                + "import android.media.AudioFormat;\n"
                + "import android.media.AudioManager;\n"
                + "import android.media.AudioTrack;\n"
                + "import android.os.Build;\n"
                + "import android.util.Log;\n"
                + "import com.chatbot.app.audio.AudioFocusCompat;\n"
                + "import com.chatbot.app.audio.TtsAudioPolicy;\n"
                + "import java.util.concurrent.atomic.AtomicBoolean;\n"
                + "import java.util.concurrent.atomic.AtomicLong;\n"
                + "\n"
                + "final class TtsAdapterUnderTest {\n"
                + "    private static final String TAG = \"TtsAdapterTest\";\n"
                + "    android.content.Context testContext;\n"
                + "    boolean routeActiveFlag;\n"
                + "    boolean headsetFlag;\n"
                + "    boolean speakerPresentFlag = true;\n"
                + "    boolean notifiedStarted;\n"
                + "    private volatile AudioTrack audioTrack;\n"
                + "    private volatile int trackSampleRate = 24000;\n"
                + "    private volatile int trackUsage = AudioAttributes.USAGE_MEDIA;\n"
                + "    private volatile int focusUsage = -1;\n"
                + "    private AudioFocusCompat.Focus currentFocusRequest;\n"
                + "    private final AtomicLong bytesWritten = new AtomicLong(0);\n"
                + "    private final AtomicBoolean playbackStartedNotified = new AtomicBoolean(false);\n"
                + "    private android.content.Context getContext() { return testContext; }\n"
                + "    private boolean isVoiceRouteActive() { return routeActiveFlag; }\n"
                + "    private boolean hasHeadsetOrBluetoothConnected(AudioManager am) { return headsetFlag; }\n"
                + "    private AudioDeviceInfo findBuiltInSpeaker() { return speakerPresentFlag ? new AudioDeviceInfo() : null; }\n"
                + "    private void notifyStarted(long generation) { notifiedStarted = true; }\n"
                + "    void requestAudioFocus(boolean inCommunication) " + focusBody + "\n"
                + "    public AudioTrack ensureTrackPlayingPublic(int sampleRate, long generation) " + trackBody + "\n"
                + "}\n";
        Map<String, String> sources = new LinkedHashMap<>();
        sources.put("TtsAdapterUnderTest.java", adapter);
        ForkedJavaHarness.run("VolumeAdapterDriver", Collections.emptyList(), sources,
                "android/app/src/main/java/com/chatbot/app/audio/TtsAudioPolicy.java",
                "android/app/src/main/java/com/chatbot/app/audio/AudioFocusCompat.java",
                HARNESS + "AudioManager.java",
                HARNESS + "AudioAttributes.java",
                HARNESS + "AudioFocusRequest.java",
                HARNESS + "AudioFormat.java",
                HARNESS + "AudioTrack.java",
                HARNESS + "AudioDeviceInfo.java",
                HARNESS + "Context.java",
                HARNESS + "Build.java",
                HARNESS + "Log.java",
                HARNESS + "VolumeAdapterDriver.java");
    }
}
