package com.chatbot.app.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;

import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

public class ChainedCrashHandlerTest {
    private final List<String> calls = new ArrayList<>();
    private final Thread thread = new Thread("worker");
    private final Throwable crash = new IllegalStateException("boom");

    @Test
    public void stepsRunInOrderBeforePreviousHandler() {
        Throwable[] seen = new Throwable[1];
        new ChainedCrashHandler(List.of(
                (t, e) -> calls.add("log " + t.getName()),
                (t, e) -> calls.add("upload")),
                (t, e) -> {
                    calls.add("previous");
                    seen[0] = e;
                }).uncaughtException(thread, crash);
        assertEquals(List.of("log worker", "upload", "previous"), calls);
        assertSame(crash, seen[0]);
    }

    @Test
    public void failingStepsNeverBlockLaterStepsOrPrevious() {
        new ChainedCrashHandler(List.of(
                (t, e) -> {
                    throw new RuntimeException("logger broken");
                },
                (t, e) -> {
                    throw new StackOverflowError();
                },
                (t, e) -> calls.add("upload")),
                (t, e) -> calls.add("previous")).uncaughtException(thread, crash);
        assertEquals(List.of("upload", "previous"), calls);
    }

    @Test
    public void noPreviousHandlerIsAllowed() {
        new ChainedCrashHandler(List.of((t, e) -> calls.add("upload")), null)
                .uncaughtException(thread, crash);
        assertEquals(List.of("upload"), calls);
    }

    @Test
    public void repeatedActivityCreationInstallsTheProcessHandlerOnce() {
        Thread.UncaughtExceptionHandler original = Thread.getDefaultUncaughtExceptionHandler();
        try {
            Thread.setDefaultUncaughtExceptionHandler((t, e) -> calls.add("system"));
            for (int created = 0; created < 3; created++) {
                ChainedCrashHandler.installOnce(List.of((t, e) -> calls.add("upload")));
            }
            Thread.getDefaultUncaughtExceptionHandler().uncaughtException(thread, crash);
            assertEquals("one crash uploads once, then reaches the system handler",
                    List.of("upload", "system"), calls);
        } finally {
            Thread.setDefaultUncaughtExceptionHandler(original);
        }
    }
}
