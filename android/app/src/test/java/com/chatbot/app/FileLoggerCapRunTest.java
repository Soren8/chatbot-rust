package com.chatbot.app;

import java.util.Collections;
import org.junit.Test;

/**
 * The real FileLogger with stub Context/Log: logging far past the size cap
 * keeps the on-disk log bounded, the newest line stays in the active file,
 * and concurrent lines keep well-formed timestamps.
 */
public final class FileLoggerCapRunTest {
    private static final String HARNESS = "android/app/src/test/resources/file_logger/";

    @Test
    public void fileLoggerRollsAtCapAndKeepsTimestamps() {
        ForkedJavaHarness.run("FileLoggerCapTest", Collections.emptyList(), Collections.emptyMap(),
                "android/app/src/main/java/com/chatbot/app/util/FileLogger.java",
                HARNESS + "Context.java",
                HARNESS + "Log.java",
                HARNESS + "FileLoggerCapTest.java");
    }
}
