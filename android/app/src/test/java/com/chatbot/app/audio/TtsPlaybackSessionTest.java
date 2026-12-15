package com.chatbot.app.audio;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.Test;

public final class TtsPlaybackSessionTest {
    private final TtsPlaybackSession session = new TtsPlaybackSession();
    private final List<Long> ended = new ArrayList<>();

    private void stop(boolean notifyStopped) {
        boolean wasActive = session.beginStop();
        session.finishStop(notifyStopped, wasActive, ended::add);
    }

    @Test
    public void idleStopDoesNotEmitEnded() {
        stop(true);
        assertTrue("a teardown stop before a session must not emit 'ended'", ended.isEmpty());
    }

    @Test
    public void activeStopEmitsEndedForTheEndingGenerationThenGoesStale() {
        long generation = session.begin();
        assertTrue(session.isCurrent(generation));

        stop(true);

        assertEquals("'ended' must carry the ending session's generation", List.of(generation), ended);
        assertFalse(session.isActive());
        assertTrue(session.isStopRequested());
        assertFalse("the old worker must see its generation as stale", session.isCurrent(generation));
    }

    @Test
    public void silentStopReplacesTheSessionWithoutEvents() {
        long first = session.begin();
        stop(false);
        long second = session.begin();
        assertTrue(ended.isEmpty());
        assertFalse(session.isCurrent(first));
        assertTrue(session.isCurrent(second));
        assertFalse(session.isStopRequested());
    }

    @Test
    public void secondStopAfterAnEndedSessionStaysSilent() {
        session.begin();
        stop(true);
        stop(true);
        assertEquals(1, ended.size());
    }
}
