package com.chatbot.app;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public final class NativeMicCaptureWiringTest {
    @Test
    public void nativeMicPluginRunsTheTestedCaptureLoop() {
        String plugin = SourceFiles.read("android/app/src/main/java/com/chatbot/app/NativeMic/NativeMicPlugin.java");
        assertTrue("NativeMicPlugin must size reads and run capture through NativeMicCapture",
                plugin.contains("NativeMicCapture.readSamples(bufferSize)")
                        && plugin.contains("NativeMicCapture.run("));
        assertFalse("getMinBufferSize returns bytes; it must not size a short[] read buffer directly",
                plugin.contains("new short[bufferSize]"));
        String handler = SourceFiles.between(plugin, "private void onCaptureReadError(", "\n    }\n");
        assertTrue("a read error must report VOICE-ERROR and release only the recorder it came from",
                handler.contains("VOICE-ERROR")
                        && handler.contains("generation == recordingGeneration.get()")
                        && handler.contains("stopRecording()"));
    }
}
