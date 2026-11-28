package com.chatbot.app;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.Map;
import org.junit.Test;

public class AudioFocusCompatApiLevelTest {

    @Test
    public void advertisedApi24HasNoUnconditionalApi26AudioFocusOrBase64Calls() {
        String app = "android/app/src/main/java/com/chatbot/app/";
        String setting = SourceFiles.read(app + "util/ServerUrlSetting.java");
        assertTrue("retain the advertised API 24 floor",
                SourceFiles.read("android/variables.gradle").contains("minSdkVersion = 24"));
        for (String[] entry : new String[][] {
                {"mic", app + "NativeMic/NativeMicPlugin.java"},
                {"handheld TTS", app + "NativeVoiceTts/NativeVoiceTtsPlugin.java"},
                {"Android Auto", app + "car/VoiceScreen.java"},
        }) {
            String name = entry[0];
            String source = SourceFiles.read(entry[1]);
            assertTrue(name + " must use the API-gated focus adapter",
                    source.contains("AudioFocusCompat.request("));
            assertFalse(name + " must not construct API-26 focus requests directly",
                    source.contains("new AudioFocusRequest.Builder"));
            assertFalse(name + " must not abandon API-26 focus directly",
                    source.contains("abandonAudioFocusRequest("));
        }
        assertTrue("origin slot encoding must remain available on API 24/25 without app desugaring",
                !setting.contains("java.util.Base64") && !setting.contains("Base64.getUrlEncoder"));
    }

    @Test
    public void audioFocusAdapterExecutesLegacyAndApi26PlatformPaths() {
        ForkedJavaHarness.run("NativeAudioFocusCompatTest", java.util.List.of(), Map.of(
                "Build.java", """
                        package android.os; public class Build {
                         public static class VERSION { public static int SDK_INT=25; }
                         public static class VERSION_CODES { public static final int O=26; }
                        }
                        """,
                "AudioAttributes.java", """
                        package android.media; public class AudioAttributes {
                         public static class Builder { public Builder setUsage(int i){return this;} public Builder setContentType(int i){return this;} public AudioAttributes build(){return new AudioAttributes();} }
                        }
                        """,
                "AudioFocusRequest.java", """
                        package android.media; public class AudioFocusRequest {
                         public static class Builder { public Builder(int i){} public Builder setAudioAttributes(AudioAttributes a){return this;} public Builder setOnAudioFocusChangeListener(AudioManager.OnAudioFocusChangeListener l){return this;} public AudioFocusRequest build(){return new AudioFocusRequest();} }
                        }
                        """,
                "AudioManager.java", """
                        package android.media; public class AudioManager {
                         public static final int AUDIOFOCUS_GAIN=1, AUDIOFOCUS_REQUEST_GRANTED=1, STREAM_MUSIC=3;
                         public interface OnAudioFocusChangeListener { void onAudioFocusChange(int change); }
                         public int legacyRequests, modernRequests, legacyAbandons, modernAbandons;
                         public int requestAudioFocus(OnAudioFocusChangeListener l,int stream,int gain){legacyRequests++;return AUDIOFOCUS_REQUEST_GRANTED;}
                         public int requestAudioFocus(AudioFocusRequest r){modernRequests++;return AUDIOFOCUS_REQUEST_GRANTED;}
                         public int abandonAudioFocus(OnAudioFocusChangeListener l){legacyAbandons++;return 1;}
                         public int abandonAudioFocusRequest(AudioFocusRequest r){modernAbandons++;return 1;}
                        }
                        """,
                "NativeAudioFocusCompatTest.java", """
                        import android.media.AudioAttributes;
                        import android.media.AudioManager;
                        import android.os.Build;
                        import com.chatbot.app.audio.AudioFocusCompat;

                        public final class NativeAudioFocusCompatTest {
                            public static void main(String[] args) {
                                AudioManager manager = new AudioManager();
                                AudioManager.OnAudioFocusChangeListener listener = change -> {};
                                AudioAttributes attrs = new AudioAttributes.Builder().build();

                                Build.VERSION.SDK_INT = 25;
                                AudioFocusCompat.Focus legacy = AudioFocusCompat.request(manager, listener, attrs,
                                        AudioManager.STREAM_MUSIC);
                                if (!legacy.granted || manager.legacyRequests != 1 || manager.modernRequests != 0) {
                                    throw new AssertionError("API 25 must use and accept legacy focus");
                                }
                                AudioFocusCompat.abandon(manager, legacy);
                                if (manager.legacyAbandons != 1 || manager.modernAbandons != 0) {
                                    throw new AssertionError("API 25 must abandon through the legacy API");
                                }

                                Build.VERSION.SDK_INT = 26;
                                AudioFocusCompat.Focus modern = AudioFocusCompat.request(manager, listener, attrs,
                                        AudioManager.STREAM_MUSIC);
                                if (!modern.granted || manager.modernRequests != 1) {
                                    throw new AssertionError("API 26 must use the attributes-based request");
                                }
                                AudioFocusCompat.abandon(manager, modern);
                                if (manager.modernAbandons != 1) {
                                    throw new AssertionError("API 26 must abandon its matching request");
                                }
                            }
                        }
                        """),
                "android/app/src/main/java/com/chatbot/app/audio/AudioFocusCompat.java");
    }
}
