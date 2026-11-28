package com.chatbot.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.chatbot.app.car.CarVoicePolicy;
import org.junit.Test;

/** Android Auto voice failure modes: pure CarVoicePolicy decisions, and VoiceScreen wiring pinned by source. */
public final class CarVoiceFailureModesTest {
    @Test
    public void carVoicePolicyBoundsCaptureTurnsAndDrain() {
        CarVoicePolicy.CaptureReads reads = new CarVoicePolicy.CaptureReads();
        assertEquals("frame processed", CarVoicePolicy.CaptureReads.PROCESS, reads.onRead(320));
        for (int error : new int[] {-1, -2, -3, -6}) {
            assertEquals("read error " + error + " stops capture", CarVoicePolicy.CaptureReads.STOP, reads.onRead(error));
        }
        CarVoicePolicy.CaptureReads idle = new CarVoicePolicy.CaptureReads();
        int logged = 0;
        for (int i = 0; i < 10000; i++) {
            assertEquals("empty read backs off", CarVoicePolicy.CaptureReads.BACK_OFF, idle.onRead(0));
            if (idle.logIdle()) logged++;
        }
        assertTrue("idle read logging must be rate-bounded, logged " + logged, logged >= 1 && logged <= 50);
        idle.onRead(320);
        idle.onRead(0);
        assertTrue("a new idle run logs its first read", idle.logIdle());

        CarVoicePolicy.TurnSlot<String> turns = new CarVoicePolicy.TurnSlot<>();
        assertEquals("idle slot starts the turn", "first", turns.offer("first"));
        assertNull("in-flight turn holds the next utterance", turns.offer("second"));
        assertNull("in-flight turn holds the next utterance", turns.offer("third"));
        assertEquals("only the newest pending utterance runs next", "third", turns.finish());
        assertNull("at most one utterance pending", turns.finish());
        assertEquals("finished slot starts the next turn", "fourth", turns.offer("fourth"));

        assertEquals("short clip drains its own length", 1000, CarVoicePolicy.drainMs(48000, 1024 * 1024, 24000));
        assertEquals("blocking writes already played beyond the buffer",
                21845, CarVoicePolicy.drainMs(10L * 1024 * 1024, 1024 * 1024, 24000));
        assertEquals("nothing written drains nothing", 0, CarVoicePolicy.drainMs(0, 1024 * 1024, 24000));
    }

    @Test
    public void carVoiceScreenWiresPolicyAndReleasesThreads() {
        String screen = SourceFiles.read("android/app/src/main/java/com/chatbot/app/car/VoiceScreen.java");
        assertTrue("capture loop must read a local recorder reference, not the field main nulls",
                screen.contains("AudioRecord record = audioRecord;") && !screen.contains("audioRecord.read("));
        assertTrue("capture loop must stop on read errors and back off with bounded logging",
                screen.contains("CarVoicePolicy.CaptureReads.STOP")
                        && screen.contains("CarVoicePolicy.CaptureReads.BACK_OFF")
                        && screen.contains("logIdle()"));
        assertTrue("utterances during an in-flight turn must go through the single-pending slot",
                screen.contains("turns.offer(pcm)") && screen.contains("turns.finish()"));
        assertTrue("TTS drain must wait only for audio still buffered",
                screen.contains("CarVoicePolicy.drainMs(") && !screen.contains("Math.min(durationMs, 30000)"));
        assertTrue("screen destroy must stop capture and shut down both executors",
                screen.contains("public void onDestroy(")
                        && screen.contains("executor.shutdown()")
                        && screen.contains("captureExecutor.shutdown()"));
    }
}
