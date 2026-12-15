package com.chatbot.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.Test;

/** Native mic recorder ownership: restart, stop ordering and stale-session guards. */
public final class MicCaptureOwnerTest {
    private final List<String> log = new ArrayList<>();
    private final MicCaptureOwner owner = new MicCaptureOwner();

    private final class FakeRecorder implements MicCaptureOwner.Recorder {
        final String name;
        boolean initialized = true;
        boolean stopThrows;

        FakeRecorder(String name) {
            this.name = name;
        }

        @Override
        public boolean isInitialized() {
            return initialized;
        }

        @Override
        public void stop() {
            log.add(name + ".stop");
            if (stopThrows) throw new IllegalStateException("stop failed");
        }

        @Override
        public void release() {
            log.add(name + ".release");
        }
    }

    private long start(FakeRecorder recorder, MicCaptureOwner.Worker worker) {
        owner.adopt(recorder);
        long generation = owner.nextGeneration();
        owner.markRecording(worker);
        return generation;
    }

    private MicCaptureOwner.Worker worker(String name) {
        return millis -> log.add(name + ".join:" + millis);
    }

    @Test
    public void stopEndsTheRecorderReadBeforeJoiningThenReleases() {
        FakeRecorder first = new FakeRecorder("first");
        start(first, worker("worker"));
        assertTrue(owner.owns(first));

        owner.stop();

        assertEquals(List.of("first.stop", "worker.join:500", "first.release"), log);
        assertFalse(owner.isRecording());
        assertFalse("the capture loop must leave once stopped", owner.owns(first));
    }

    @Test
    public void startWhileRecordingRestartsInsteadOfRejecting() {
        FakeRecorder first = new FakeRecorder("first");
        start(first, worker("w1"));

        assertTrue("a reload that left capture running must be restarted", owner.stopIfRecording());
        FakeRecorder second = new FakeRecorder("second");
        start(second, worker("w2"));

        assertEquals(List.of("first.stop", "w1.join:500", "first.release"), log);
        assertFalse(owner.owns(first));
        assertTrue(owner.owns(second));
    }

    @Test
    public void startWhenIdleTouchesNothing() {
        assertFalse(owner.stopIfRecording());
        assertTrue(log.isEmpty());
    }

    @Test
    public void staleGenerationsAreDroppedAndCannotStopTheNewSession() {
        long first = start(new FakeRecorder("first"), worker("w1"));
        owner.stop();
        long second = start(new FakeRecorder("second"), worker("w2"));
        log.clear();

        assertFalse("PCM queued before a restart must be dropped", owner.accepts(first));
        assertTrue(owner.accepts(second));
        assertFalse("a read error from the old recorder must not stop the new one", owner.stopIfCurrent(first));
        assertTrue(log.isEmpty());
        assertTrue(owner.stopIfCurrent(second));
        assertEquals(List.of("second.stop", "w2.join:500", "second.release"), log);
        assertFalse("PCM after notification Stop must be dropped", owner.accepts(second));
    }

    @Test
    public void uninitializedOrFailingRecorderIsStillReleased() {
        FakeRecorder broken = new FakeRecorder("broken");
        broken.initialized = false;
        start(broken, worker("w"));
        owner.stop();
        assertEquals(List.of("w.join:500", "broken.release"), log);

        log.clear();
        FakeRecorder throwing = new FakeRecorder("throwing");
        throwing.stopThrows = true;
        start(throwing, worker("w"));
        owner.stop();
        assertEquals(List.of("throwing.stop", "w.join:500", "throwing.release"), log);
    }

    @Test
    public void recorderReplacedDuringJoinIsNotReleasedByTheOldStop() {
        FakeRecorder first = new FakeRecorder("first");
        FakeRecorder second = new FakeRecorder("second");
        start(first, millis -> {
            log.add("join");
            owner.adopt(second);
        });

        owner.stop();

        assertEquals(List.of("first.stop", "join"), log);
    }

    @Test
    public void interruptedJoinKeepsTheInterruptAndReleases() {
        start(new FakeRecorder("r"), millis -> {
            throw new InterruptedException();
        });
        try {
            owner.stop();
            assertTrue(Thread.currentThread().isInterrupted());
            assertEquals(List.of("r.stop", "r.release"), log);
        } finally {
            Thread.interrupted();
        }
    }
}
