package com.chatbot.app.car;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.Test;

/** Exit or disconnect ends an in-flight Android Auto turn instead of posting or speaking it. */
public final class CarVoiceSessionStopTest {
    private static final DurableVoiceProtocol.Sleeper NO_RETRY = ms -> {
        throw new AssertionError("a stopped session must not back off and retry");
    };

    @Test
    public void gateThrowsOnlyAfterStop() throws Exception {
        CarVoicePolicy.SessionGate gate = new CarVoicePolicy.SessionGate();
        assertFalse(gate.stopped());
        gate.check();
        gate.stop();
        assertTrue(gate.stopped());
        assertThrows(CarVoicePolicy.SessionStopped.class, gate::check);
    }

    @Test
    public void admissionStopsOnFirstAttemptWithoutRetry() {
        CarVoicePolicy.SessionGate gate = new CarVoicePolicy.SessionGate();
        gate.stop();
        List<String> sent = new ArrayList<>();
        assertThrows(CarVoicePolicy.SessionStopped.class, () -> DurableVoiceProtocol.retryAdmission("key", key -> {
            gate.check();
            sent.add(key);
            return "admitted";
        }, NO_RETRY));
        assertTrue("nothing is posted after stop", sent.isEmpty());
    }

    @Test
    public void stopDuringRetryEndsAdmission() {
        CarVoicePolicy.SessionGate gate = new CarVoicePolicy.SessionGate();
        int[] attempts = {0};
        assertThrows(CarVoicePolicy.SessionStopped.class, () -> DurableVoiceProtocol.retryAdmission("key", key -> {
            gate.check();
            attempts[0]++;
            throw new java.io.IOException("lost response");
        }, ms -> {
            gate.stop();
            gate.check();
        }));
        assertEquals(1, attempts[0]);
    }

    @Test
    public void ttsAdmissionStopsWithoutRenewal() {
        CarVoicePolicy.SessionGate gate = new CarVoicePolicy.SessionGate();
        gate.stop();
        int[] opened = {0};
        assertThrows(CarVoicePolicy.SessionStopped.class, () -> DurableVoiceProtocol.openTts("sentence", key -> {
            gate.check();
            return "token";
        }, token -> ++opened[0], NO_RETRY));
        assertEquals("no TTS stream opens after stop", 0, opened[0]);
    }
}
