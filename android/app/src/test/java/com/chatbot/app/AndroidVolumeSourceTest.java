package com.chatbot.app;

import static org.junit.Assert.assertFalse;

import org.junit.Test;

/** Android must never change the user's system volume; hardware keys follow the active stream. */
public final class AndroidVolumeSourceTest {
    /** USAGE_VOICE_COMMUNICATION focus is not a stream write. */
    @Test
    public void micBackendNeverTouchesVoiceCallStream() {
        String plugin = SourceFiles.read("android/app/src/main/java/com/chatbot/app/NativeMic/NativeMicPlugin.java");
        assertFalse("NativeMic must never write a stream volume: routing holds mode/speakerphone, the user owns every stream level",
                plugin.contains("setStreamVolume") || plugin.contains("adjustStreamVolume"));
    }

    @Test
    public void hardwareVolumeKeysFollowActiveTtsStream() {
        String activity = SourceFiles.read("android/app/src/main/java/com/chatbot/app/MainActivity.java");
        assertFalse("MainActivity must not pin hardware keys to any stream: voice-mode comm TTS owns the call stream, standalone owns music",
                activity.contains("setVolumeControlStream"));
    }
}
