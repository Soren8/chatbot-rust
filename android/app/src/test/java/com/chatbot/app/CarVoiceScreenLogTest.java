package com.chatbot.app;

import static org.junit.Assert.assertFalse;

import org.junit.Test;

public class CarVoiceScreenLogTest {

    /**
     * FileLogger persists these lines and the crash reporter can upload them.
     * Keep HTTP status and audio diagnostics, but never pass turn payloads.
     */
    @Test
    public void carVoiceLogsExcludeTurnContentAndTtsTokens() {
        String[] lines = SourceFiles.read("android/app/src/main/java/com/chatbot/app/car/VoiceScreen.java")
                .split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (!line.contains("FileLogger.log(")) {
                continue;
            }
            for (String sensitive : new String[] {
                    "+ text", "+ response", "+ token", "+ body", "+ err",
                    "+ lastTranscription", "text.substring", "response.substring",
                    "token=", "body=", "error=",
            }) {
                assertFalse("VoiceScreen.java:" + (i + 1) + " logs turn content or a token ("
                        + sensitive + "): " + line, line.contains(sensitive));
            }
        }
    }
}
