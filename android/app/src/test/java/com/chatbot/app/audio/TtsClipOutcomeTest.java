package com.chatbot.app.audio;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import org.junit.Test;

public class TtsClipOutcomeTest {

    @Test
    public void ttsOutcomesDistinguishExpiryFromFailure() {
        assertEquals("404 token expiry must remain distinguishable from clip failure",
                TtsClipOutcome.EXPIRED,
                TtsClipOutcome.forFailure(new TtsClipOutcome.ExpiredToken()));
        assertEquals("transport failure must not masquerade as played",
                TtsClipOutcome.FAILED,
                TtsClipOutcome.forFailure(new IOException("offline")));
        assertTrue("404 status maps to expired", TtsClipOutcome.isExpiredHttpStatus(404));
        assertFalse("authentication/authorization failures remain permanent failures",
                TtsClipOutcome.isExpiredHttpStatus(401) || TtsClipOutcome.isExpiredHttpStatus(403));
    }
}
