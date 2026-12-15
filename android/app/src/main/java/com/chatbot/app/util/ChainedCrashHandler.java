package com.chatbot.app.util;

import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Uncaught-exception handler that runs best-effort steps (log, upload)
 * before chaining to the previous handler. A failing step never prevents the
 * later steps or the previous handler from running.
 *
 * <p>Pure Java (no Android imports); see {@code ChainedCrashHandlerTest}.
 */
public final class ChainedCrashHandler implements Thread.UncaughtExceptionHandler {
    private static final AtomicBoolean installed = new AtomicBoolean();

    private final List<Thread.UncaughtExceptionHandler> steps;
    private final Thread.UncaughtExceptionHandler previous;

    public ChainedCrashHandler(List<Thread.UncaughtExceptionHandler> steps,
            Thread.UncaughtExceptionHandler previous) {
        this.steps = steps;
        this.previous = previous;
    }

    /**
     * Installs the steps as the process default handler, chaining to the
     * current one. Returns false when an earlier call already installed them.
     */
    public static boolean installOnce(List<Thread.UncaughtExceptionHandler> steps) {
        if (!installed.compareAndSet(false, true)) {
            return false;
        }
        Thread.setDefaultUncaughtExceptionHandler(
                new ChainedCrashHandler(steps, Thread.getDefaultUncaughtExceptionHandler()));
        return true;
    }

    @Override
    public void uncaughtException(Thread thread, Throwable throwable) {
        for (Thread.UncaughtExceptionHandler step : steps) {
            try {
                step.uncaughtException(thread, throwable);
            } catch (Throwable ignored) {
            }
        }
        if (previous != null) {
            previous.uncaughtException(thread, throwable);
        }
    }
}
