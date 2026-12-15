package com.chatbot.app.audio;

import static org.junit.Assert.assertEquals;

import org.junit.After;
import org.junit.Test;

/** Lock-screen Stop and the screen-off keep-alive reach whichever mic plugin is live. */
public final class VoiceModeNativeHooksTest {
    @After
    public void clear() {
        VoiceModeNativeHooks.setHandler(null);
        VoiceModeNativeHooks.setKeepAliveHandler(null);
    }

    @Test
    public void stopAndKeepAliveReachTheRegisteredHandlers() {
        int[] stops = {0};
        int[] keepAlives = {0};
        VoiceModeNativeHooks.setHandler(() -> stops[0]++);
        VoiceModeNativeHooks.setKeepAliveHandler(() -> keepAlives[0]++);

        VoiceModeNativeHooks.requestStop();
        VoiceModeNativeHooks.keepWebViewAlive();

        assertEquals(1, stops[0]);
        assertEquals(1, keepAlives[0]);
    }

    @Test
    public void destroyedPluginNoLongerReceivesCalls() {
        int[] stops = {0};
        VoiceModeNativeHooks.setHandler(() -> stops[0]++);
        VoiceModeNativeHooks.setHandler(null);
        VoiceModeNativeHooks.setKeepAliveHandler(null);

        VoiceModeNativeHooks.requestStop();
        VoiceModeNativeHooks.keepWebViewAlive();

        assertEquals(0, stops[0]);
    }
}
