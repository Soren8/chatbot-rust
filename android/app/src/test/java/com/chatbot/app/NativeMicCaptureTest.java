package com.chatbot.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.Test;

public final class NativeMicCaptureTest {
    private static final int SAMPLE_RATE = 16000;
    /** AudioRecord read error codes. */
    private static final int ERROR = -1;
    private static final int ERROR_BAD_VALUE = -2;
    private static final int ERROR_INVALID_OPERATION = -3;
    private static final int ERROR_DEAD_OBJECT = -6;
    /** Reads allowed before a test source forces the loop to end; a spinning loop hits it. */
    private static final int SPIN_CAP = 1000;

    /** Scripted AudioRecord: returns each entry in turn (sample count, or a negative error), then 0. */
    private static final class ScriptedSource implements NativeMicCapture.Source {
        final int[] script;
        final List<Integer> requested = new ArrayList<>();
        int reads;
        short next;

        ScriptedSource(int... script) {
            this.script = script;
        }

        boolean running() {
            return reads < SPIN_CAP && reads < script.length + 1;
        }

        @Override
        public int read(short[] buffer, int offset, int length) {
            requested.add(length);
            int result = reads < script.length ? script[reads] : 0;
            reads++;
            for (int i = 0; i < result; i++) {
                buffer[offset + i] = next++;
            }
            return result;
        }
    }

    private static List<byte[]> runCapture(ScriptedSource source, int readSamples, int[] status) {
        List<byte[]> frames = new ArrayList<>();
        status[0] = NativeMicCapture.run(source, readSamples, source::running, frames::add);
        return frames;
    }

    @Test
    public void readSizeIsMinBufferBytesAsSamples() {
        assertEquals("1280-byte min buffer is 640 16-bit samples", 640, NativeMicCapture.readSamples(1280));
        assertEquals("1920-byte min buffer is 960 16-bit samples", 960, NativeMicCapture.readSamples(1920));
        int readMs = NativeMicCapture.readSamples(1280) * 1000 / SAMPLE_RATE;
        assertEquals("a 1280-byte min buffer must block for 40 ms per read", 40, readMs);
    }

    @Test
    public void loopRequestsTheSizedRead() {
        ScriptedSource source = new ScriptedSource(640);
        int readSamples = NativeMicCapture.readSamples(1280);
        runCapture(source, readSamples, new int[1]);
        assertFalse(source.requested.isEmpty());
        for (int length : source.requested) {
            assertEquals("every read must request the sized sample count 640", 640, length);
        }
    }

    @Test
    public void framesAreTwentyMsLittleEndianAndContiguous() {
        ScriptedSource source = new ScriptedSource(640, 500, 100);
        int[] status = new int[1];
        List<byte[]> frames = runCapture(source, 640, status);
        assertEquals("clean stop returns 0", 0, status[0]);
        assertEquals("1240 samples are 3 full frames plus 1 partial", 4, frames.size());
        for (int i = 0; i < 3; i++) {
            assertEquals("full frame " + i + " is 640 bytes", NativeMicCapture.CHUNK_SAMPLES * 2, frames.get(i).length);
        }
        assertEquals("partial frame flushed at stop is 280 samples", 280 * 2, frames.get(3).length);
        int expected = 0;
        for (byte[] frame : frames) {
            for (int i = 0; i < frame.length; i += 2) {
                int sample = (frame[i] & 0xff) | (frame[i + 1] << 8);
                assertEquals("sample out of order or not little-endian", expected, sample);
                expected++;
            }
        }
    }

    @Test
    public void zeroReadContinues() {
        ScriptedSource source = new ScriptedSource(0, 0, 320);
        int[] status = new int[1];
        List<byte[]> frames = runCapture(source, 640, status);
        assertEquals("zero reads are not errors", 0, status[0]);
        assertTrue("data after zero reads is framed", frames.size() == 1 && frames.get(0).length == 640);
    }

    @Test
    public void negativeReadEndsCaptureWithoutSpinning() {
        for (int error : new int[] { ERROR, ERROR_BAD_VALUE, ERROR_INVALID_OPERATION, ERROR_DEAD_OBJECT }) {
            ScriptedSource source = new ScriptedSource(100, error, 640, 640);
            int[] status = new int[1];
            List<byte[]> frames = runCapture(source, 640, status);
            assertEquals("read error " + error + " must end the loop after 2 reads", 2, source.reads);
            assertEquals("read error " + error + " is returned to the caller", error, status[0]);
            assertTrue("samples read before error " + error + " are flushed as one partial frame",
                    frames.size() == 1 && frames.get(0).length == 200);
        }
    }
}
