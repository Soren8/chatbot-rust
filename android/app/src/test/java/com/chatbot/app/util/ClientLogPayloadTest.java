package com.chatbot.app.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

public class ClientLogPayloadTest {
    private final List<Throwable> failures = new ArrayList<>();

    private static ServerUrlSetting.Store override(String value) {
        return new ServerUrlSetting.Store() {
            @Override
            public String saved() {
                return value;
            }

            @Override
            public void save(String ignored) {
                throw new AssertionError("origin resolution must not write");
            }
        };
    }

    @Test
    public void flavorResourceIsNormalized() {
        assertEquals("https://chat.example",
                ClientLogPayload.flavorUrl(() -> " https://chat.example// ", failures::add));
        assertNull(ClientLogPayload.flavorUrl(() -> {
            throw new IllegalStateException("no resource");
        }, failures::add));
        assertEquals(1, failures.size());
    }

    @Test
    public void originFollowsCurrentSelectionPerCall() {
        String[] saved = {null};
        ServerUrlSetting.Store store = override(null);
        ServerUrlSetting.Store live = new ServerUrlSetting.Store() {
            @Override
            public String saved() {
                return saved[0];
            }

            @Override
            public void save(String ignored) {
            }
        };
        assertEquals("https://flavor.example",
                ClientLogPayload.origin(() -> live, () -> "https://flavor.example", failures::add));
        saved[0] = "https://switched.example";
        assertEquals("override selected after init applies to later reports",
                "https://switched.example",
                ClientLogPayload.origin(() -> live, () -> "https://flavor.example", failures::add));
        assertEquals("invalid override falls back to the flavor",
                "https://flavor.example",
                ClientLogPayload.origin(() -> override("http://plain.example"),
                        () -> "https://flavor.example", failures::add));
        assertEquals(ServerUrlResolver.FALLBACK_URL,
                ClientLogPayload.origin(() -> store, () -> null, failures::add));
        assertTrue(failures.isEmpty());
    }

    @Test
    public void failedSelectionFallsBackToCanonicalFlavor() {
        assertEquals("https://flavor.example", ClientLogPayload.origin(() -> {
            throw new IllegalStateException("prefs unavailable");
        }, () -> "https://flavor.example", failures::add));
        assertNull("no flavor, no target", ClientLogPayload.origin(() -> {
            throw new IllegalStateException("prefs unavailable");
        }, () -> "", failures::add));
        assertEquals(2, failures.size());
    }

    @Test
    public void reportsTargetClientLogsEndpoint() {
        assertEquals("https://chat.example/client_logs", ClientLogPayload.endpoint("https://chat.example"));
    }

    @Test
    public void reportBodyIsOneTruncatedLine() {
        assertEquals("ERROR: boom | again\n", ClientLogPayload.reportBody("ERROR", "boom\nagain"));
        String body = ClientLogPayload.reportBody("WARN", "x".repeat(2000));
        assertEquals(ClientLogPayload.MAX_LINE_CHARS + 1, body.length());
    }

    @Test
    public void crashBodyCarriesThreadStackAndRecentHistory() {
        List<String> history = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            history.add("line " + i);
        }
        String body = ClientLogPayload.crashBody("main", "java.lang.IllegalStateException: x\n\tat A.b\n", history);
        assertTrue(body.startsWith("CRASH: uncaught exception on thread main\njava.lang.IllegalStateException: x\n\tat A.b\n"));
        assertFalse("older history is dropped", body.contains("line 37\n"));
        assertTrue("62 most recent lines kept", body.contains("line 38\n") && body.endsWith("line 99\n"));
        assertTrue(ClientLogPayload.crashBody(null, null, List.of())
                .equals("CRASH: uncaught exception on thread unknown\n"));
    }

    @Test
    public void jsonPayloadEscapesBody() {
        assertEquals("{\"source\":\"android\",\"lines\":[\"a\\\"b\\\\c\\nd\\te\\u0001\"]}",
                ClientLogPayload.json("a\"b\\c\nd\te\u0001"));
    }
}
