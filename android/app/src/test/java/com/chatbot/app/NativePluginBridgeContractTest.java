package com.chatbot.app;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.Manifest;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;
import com.getcapacitor.annotation.Permission;
import com.getcapacitor.annotation.PermissionCallback;
import java.lang.reflect.Method;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.junit.Test;

/**
 * The runtime annotations Capacitor reads by reflection to build the JS
 * bridge: which methods page JS can call and which permission callbacks it
 * can resume.
 */
public final class NativePluginBridgeContractTest {
    private static Set<String> bridgeMethods(Class<?> plugin) {
        Set<String> names = new TreeSet<>();
        for (Method method : plugin.getDeclaredMethods()) {
            if (method.isAnnotationPresent(PluginMethod.class)) names.add(method.getName());
        }
        return names;
    }

    @Test
    public void secureKeyBridgeNeverExportsAStoredKeyGetter() {
        assertEquals("page JS may derive, store, seal, unlock, purge and clear; never read a cached key back",
                new TreeSet<>(Set.of("deriveKeyFromPassword", "storeKey", "sealCachedCredentials",
                        "unlockCachedLogin", "purgeCachedCookies", "clearKey")),
                bridgeMethods(NativeSecureKeyPlugin.class));
    }

    @Test
    public void loggerBridgeLetsPageJsReportErrors() {
        assertEquals("page JS logs locally, reports errors to the server and reads or clears the recent log",
                new TreeSet<>(Set.of("log", "report", "recent", "clear")),
                bridgeMethods(com.chatbot.app.Logger.LoggerPlugin.class));
    }

    @Test
    public void voiceTtsBridgeLetsPageJsPauseAndResumePlayback() {
        assertEquals("barge-in pauses TTS and resumes it when the sound was not speech",
                new TreeSet<>(Set.of("beginSession", "enqueue", "markEndOfQueue", "play", "stop",
                        "pause", "resume")),
                bridgeMethods(NativeVoiceTtsPlugin.class));
    }

    @Test
    public void micPermissionsResumeThroughDeclaredCallbacks() throws Exception {
        CapacitorPlugin plugin = NativeMicPlugin.class.getAnnotation(CapacitorPlugin.class);
        assertNotNull(plugin);
        Map<String, String[]> aliases = new TreeMap<>();
        for (Permission permission : plugin.permissions()) aliases.put(permission.alias(), permission.strings());
        assertArrayEquals(new String[] {Manifest.permission.RECORD_AUDIO}, aliases.get("microphone"));
        assertArrayEquals("API 33+ needs POST_NOTIFICATIONS before the FGS notice",
                new String[] {Manifest.permission.POST_NOTIFICATIONS}, aliases.get("notifications"));

        // @CapacitorPlugin never delivers handleRequestPermissionsResult: the
        // prompt resumes only through these annotated callbacks.
        for (String callback : new String[] {
                "onMicrophonePermission", "startAfterPermission", "onNotificationPermissionForVoiceRoute"}) {
            Method method = NativeMicPlugin.class.getDeclaredMethod(callback, PluginCall.class);
            assertTrue(callback + " must be a permission callback",
                    method.isAnnotationPresent(PermissionCallback.class));
        }
        assertTrue(bridgeMethods(NativeMicPlugin.class).containsAll(
                Set.of("requestPermission", "start", "stop", "isRecording", "enterVoiceRoute", "exitVoiceRoute")));
    }
}
