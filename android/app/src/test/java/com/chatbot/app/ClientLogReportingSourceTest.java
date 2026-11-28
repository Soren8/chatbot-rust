package com.chatbot.app;

import static org.junit.Assert.assertTrue;

import org.junit.Test;

public final class ClientLogReportingSourceTest {
    /**
     * The reporter must be a no-op outside debug builds, must use the session
     * cookie (no CSRF available to native), and the crash handler must upload
     * synchronously before chaining to the previous handler.
     */
    @Test
    public void androidCrashAndErrorReportingIsDebugGatedAndCookieAuthorized() {
        String reporter = SourceFiles.read("android/app/src/main/java/com/chatbot/app/util/ClientLogReporter.java");
        String activity = SourceFiles.read("android/app/src/main/java/com/chatbot/app/MainActivity.java");
        String logger = SourceFiles.read("android/app/src/main/java/com/chatbot/app/Logger/LoggerPlugin.java");
        String fileLogger = SourceFiles.read("android/app/src/main/java/com/chatbot/app/util/FileLogger.java");

        assertTrue("reporting must be gated to debug builds; release stays silent",
                reporter.contains("BuildConfig.DEBUG"));
        assertTrue("reports must target the /client_logs ingest endpoint", reporter.contains("/client_logs"));
        assertTrue("the reporter must authorize via the session cookie (native has no CSRF token)",
                reporter.contains("getCookie"));
        assertTrue("crash reports must include the recent FileLogger ring history",
                reporter.contains("reportCrash") && reporter.contains("snapshotLines"));

        assertTrue("MainActivity must install an uncaught exception reporter",
                activity.contains("installCrashReporter") && activity.contains("setDefaultUncaughtExceptionHandler"));
        int handlerStart = activity.indexOf("private void installCrashReporter()");
        assertTrue("installCrashReporter must be declared", handlerStart >= 0);
        int handlerEnd = activity.indexOf("previous.uncaughtException(thread, throwable)", handlerStart);
        assertTrue("crash handler must chain to the previous handler", handlerEnd >= 0);
        assertTrue("crash handler must upload via ClientLogReporter before chaining",
                activity.substring(handlerStart, handlerEnd).contains("ClientLogReporter.reportCrash"));

        assertTrue("Logger plugin must expose report() so JS errors reach the server",
                logger.contains("public void report(") && logger.contains("ClientLogReporter.report"));
        assertTrue("FileLogger must keep an in-memory ring for crash reports",
                fileLogger.contains("snapshotLines") && fileLogger.contains("ring.addLast"));
    }
}
