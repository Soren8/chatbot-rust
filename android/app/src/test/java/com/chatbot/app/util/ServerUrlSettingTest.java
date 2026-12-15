package com.chatbot.app.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import org.junit.Test;

/**
 * Override selection over the flavor default, https-origin validation via
 * java.net.URI (including IPv6), collision-free origin slot tokens, legacy
 * fallback for corrupt overrides, and the server-switch purge/save order.
 */
public class ServerUrlSettingTest {

    private static final String FLAVOR_DEFAULT = "https://chat.staging.example.com";

    private static final class EmptyStore implements ServerUrlSetting.Store {
        @Override public String saved() { return null; }
        @Override public void save(String value) { throw new AssertionError("read-only fixture"); }
    }

    private static final class ValueStore implements ServerUrlSetting.Store {
        private String value;
        ValueStore(String initial) { this.value = initial; }
        @Override public String saved() { return value; }
        @Override public void save(String v) { value = v; }
    }

    @Test
    public void selectedFallsBackToFlavorDefault() {
        assertEquals(FLAVOR_DEFAULT, ServerUrlSetting.selected(new EmptyStore(), FLAVOR_DEFAULT));
    }

    @Test
    public void selectedFallsBackToResolverFallbackWhenEverythingNull() {
        assertEquals(ServerUrlResolver.FALLBACK_URL, ServerUrlSetting.selected(null, null));
    }

    @Test
    public void validOverrideWinsOverFlavorDefault() {
        assertEquals("https://chat.example.net",
                ServerUrlSetting.selected(new ValueStore("https://chat.example.net"), FLAVOR_DEFAULT));
    }

    @Test
    public void corruptStoredOverrideFallsBackToDefault() {
        assertEquals("corrupt", FLAVOR_DEFAULT,
                ServerUrlSetting.selected(new ValueStore("not a url"), FLAVOR_DEFAULT));
        assertEquals("empty", FLAVOR_DEFAULT,
                ServerUrlSetting.selected(new ValueStore(""), FLAVOR_DEFAULT));
    }

    @Test
    public void validOverrideAccepted() {
        assertEquals("whitespaceTrimmedOverride", "https://chat.example.net",
                ServerUrlSetting.validate("  https://chat.example.net  "));
        assertEquals("hostNormalizedAndTrailingSlashStripped", "https://chat.example.net",
                ServerUrlSetting.validate("https://CHAT.Example.NET/"));
        assertEquals("defaultPortCollapsed", "https://chat.example.net",
                ServerUrlSetting.validate("https://chat.example.net:443"));
        assertEquals("hostPortOverrideAccepted", "https://chat.example.net:8443",
                ServerUrlSetting.validate("https://chat.example.net:8443"));
        assertEquals("ipv6WithPortAccepted", "https://[2001:db8::1]:8443",
                ServerUrlSetting.validate("https://[2001:db8::1]:8443"));
        assertEquals("ipv6WithoutPortAccepted", "https://[2001:db8::1]",
                ServerUrlSetting.validate("https://[2001:db8::1]/"));
    }

    @Test
    public void rejectedInputsAreNotApplied() {
        for (String bad : new String[] {
                null, "", "   ", "http://chat.example.net", "https://",
                "https://user:pass@chat.example.net", "https://chat.example.net?q=1",
                "https://chat.example.net#frag", "https://chat.example.net/set",
                "https://chat.example.net/set/x", "https://chat.example.net:0",
                "https://chat.example.net:99999", "https://chat.example.net:80x",
                "https://chat.example.net:443:8080", "https://chat.example.net:0808",
                "https://chat.example.net:", "https://chat example.net",
                "chat.example.net", "https:///chat",
        }) {
            assertNull("rejected: " + bad, ServerUrlSetting.validate(bad));
        }
    }

    @Test
    public void originSlotTokenIsCollisionFree() {
        String token = ServerUrlSetting.originSlotToken("https://a.example.com:8443");
        assertTrue("tokenIsUrlSafeBase64", token.matches("[A-Za-z0-9_-]+"));
        assertEquals("existingUnpaddedUrlBase64Encoding",
                Base64.getUrlEncoder().withoutPadding().encodeToString(
                        "https://a.example.com:8443".getBytes(StandardCharsets.UTF_8)),
                token);
        assertNotEquals("schemeChangesToken",
                ServerUrlSetting.originSlotToken("http://a.example.com:80"),
                ServerUrlSetting.originSlotToken("https://a.example.com:80"));
        assertNotEquals("portChangesToken",
                ServerUrlSetting.originSlotToken("https://a.example.com:80"),
                ServerUrlSetting.originSlotToken("https://a.example.com:8080"));
        assertNotEquals("hostChangesToken",
                ServerUrlSetting.originSlotToken("https://a.example.com"),
                ServerUrlSetting.originSlotToken("https://b.example.com"));
        assertEquals("sameOriginSameToken",
                ServerUrlSetting.originSlotToken("https://a.example.com:8443"),
                ServerUrlSetting.originSlotToken("https://a.example.com:8443"));
    }

    @Test
    public void credentialSlotBindsOrigin() {
        assertEquals("demo_user", ServerUrlSetting.credentialSlot(null, "demo_user"));
        String slotA = ServerUrlSetting.credentialSlot("https://chat.example.com", "user");
        String slotB = ServerUrlSetting.credentialSlot("https://chat.example.com:8443", "user");
        String slotC = ServerUrlSetting.credentialSlot("http://chat.example.com", "user");
        assertNotEquals("portChangeMovesSlot", slotA, slotB);
        assertNotEquals("schemeChangeMovesSlot", slotA, slotC);
        // Legacy keys start with ":" for the account; token slots never do.
        assertFalse("noLegacyCollision",
                ServerUrlSetting.credentialSlot("https://chat.example.com", "user").startsWith(":"));
    }

    /**
     * Cookie jars are host-scoped, so an old "session" cookie would otherwise
     * be sent to a newly selected origin on another port.
     */
    @Test
    public void switchPurgeCoversSessionAndCredentials() {
        for (String name : new String[] {
                "session", "remember", "remember-demo_user", "enc_key", "enc_key-demo_user",
        }) {
            assertTrue("purged on switch: " + name, ServerUrlSetting.isServerSwitchCookie(name));
        }
    }

    @Test
    public void switchPurgePreservesUnrelated() {
        for (String keep : new String[] {
                null, "", "other", "csrf", "preferences",
                "sessionid", "sessions", "session_token", "Session",
        }) {
            assertFalse("preserved: " + keep, ServerUrlSetting.isServerSwitchCookie(keep));
        }
    }

    private static final class RecordingBoundary implements ServerUrlSetting.SwitchBoundary {
        final boolean purgeResult;
        final boolean saveResult;
        final List<String> order = new ArrayList<>();
        String savedValue = "unset";

        RecordingBoundary(boolean purgeResult, boolean saveResult) {
            this.purgeResult = purgeResult;
            this.saveResult = saveResult;
        }

        @Override
        public boolean purgeOld(String oldOrigin) {
            order.add("purge:" + oldOrigin);
            return purgeResult;
        }

        @Override
        public boolean persistNew(String value) {
            order.add("save");
            savedValue = value;
            return saveResult;
        }
    }

    @Test
    public void switchNoopLeavesBoundaryUntouched() {
        RecordingBoundary boundary = new RecordingBoundary(true, true);
        ServerUrlSetting.SwitchOutcome outcome = ServerUrlSetting.executeSwitch(
                "https://chat.example.com", "https://chat.example.com",
                "https://chat.example.com", boundary);
        assertTrue("noopSucceedsWithoutApplying",
                !outcome.applied && outcome.success && outcome.error == null);
        assertTrue("noopTouchesNoBoundary", boundary.order.isEmpty());
    }

    @Test
    public void switchPurgeFailureBlocksSave() {
        RecordingBoundary boundary = new RecordingBoundary(false, true);
        ServerUrlSetting.SwitchOutcome outcome = ServerUrlSetting.executeSwitch(
                "https://old.example.com", "https://new.example.com",
                "https://new.example.com", boundary);
        assertTrue("purgeFailureFails", !outcome.success && !outcome.applied);
        assertTrue("purgeFailureExplainsRetry", outcome.error != null && !outcome.error.isEmpty());
        assertFalse("saveBlockedAfterPurgeFailure", boundary.order.contains("save"));
        assertEquals("purgeAttemptedOnce", 1, boundary.order.size());
    }

    @Test
    public void switchSuccessOrdersPurgeBeforeSave() {
        RecordingBoundary boundary = new RecordingBoundary(true, true);
        ServerUrlSetting.SwitchOutcome outcome = ServerUrlSetting.executeSwitch(
                "https://old.example.com", "https://new.example.com",
                "https://new.example.com", boundary);
        assertTrue("switchApplies", outcome.success && outcome.applied);
        assertEquals("purgeThenSave", 2, boundary.order.size());
        assertTrue("purgeBeforeSave", boundary.order.get(0).startsWith("purge:"));
        assertEquals("saveAfterPurge", "save", boundary.order.get(1));
        assertEquals("savesNewSelection", "https://new.example.com", boundary.savedValue);
    }

    @Test
    public void switchSaveFailureReportsWithoutApplying() {
        RecordingBoundary boundary = new RecordingBoundary(true, false);
        ServerUrlSetting.SwitchOutcome outcome = ServerUrlSetting.executeSwitch(
                "https://old.example.com", "https://new.example.com",
                "https://new.example.com", boundary);
        assertTrue("saveFailureFails", !outcome.success && !outcome.applied);
        assertTrue("saveFailureExplainsRetry", outcome.error != null && !outcome.error.isEmpty());
        assertEquals("purgeRanSaveRan", 2, boundary.order.size());
    }

    @Test
    public void switchResetClearsOverrideOnSuccess() {
        RecordingBoundary boundary = new RecordingBoundary(true, true);
        ServerUrlSetting.SwitchOutcome outcome = ServerUrlSetting.executeSwitch(
                "https://old.example.com", "https://chat.example.com", null, boundary);
        assertTrue("resetApplies", outcome.success && outcome.applied);
        assertNull("resetClearsOverride", boundary.savedValue);
    }
}
