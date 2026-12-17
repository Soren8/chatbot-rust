package com.chatbot.app.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.chatbot.app.CredentialCookies;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import org.junit.Test;

public class ServerUrlSelectionTest {
    private static final String FLAVOR = "https://physical.example";

    private static final class MapPrefs implements ServerUrlSelection.Prefs {
        final Map<String, String> values = new HashMap<>();
        boolean commitOk = true;
        boolean unreadable;

        @Override
        public String getString(String key) {
            if (unreadable) {
                throw new IllegalStateException("prefs unreadable");
            }
            return values.get(key);
        }

        @Override
        public boolean commitString(String key, String valueOrNull) {
            if (!commitOk) {
                return false;
            }
            if (valueOrNull == null) {
                values.remove(key);
            } else {
                values.put(key, valueOrNull);
            }
            return true;
        }
    }

    /** Cookie jar that records expiries and acknowledges on demand. */
    private static final class FakeJar implements ServerUrlSelection.CookieJar {
        String header;
        Boolean acknowledge = true;
        boolean throwOnRead;
        final List<String> expired = new ArrayList<>();
        final List<Consumer<Boolean>> unacknowledged = new ArrayList<>();
        int flushes;
        int removeExpired;

        @Override
        public String getCookie(String origin) {
            if (throwOnRead) {
                throw new IllegalStateException("jar unavailable");
            }
            return header;
        }

        @Override
        public void setCookie(String origin, String value, Consumer<Boolean> acknowledged) {
            expired.add(origin + " " + value);
            if (acknowledge == null) {
                unacknowledged.add(acknowledged);
            } else {
                acknowledged.accept(acknowledge);
            }
        }

        @Override
        public void removeExpiredCookie() {
            removeExpired++;
        }

        @Override
        public void flush() {
            flushes++;
        }
    }

    /** Main thread that queues posts so delivery order is observable. */
    private static final class QueueMain implements ServerUrlSelection.MainThread {
        final List<Runnable> posted = new ArrayList<>();
        final List<Runnable> delayed = new ArrayList<>();

        @Override
        public void post(Runnable action) {
            posted.add(action);
        }

        @Override
        public void postDelayed(Runnable action, long delayMs) {
            assertEquals(2500L, delayMs);
            delayed.add(action);
        }

        void drain() {
            while (!posted.isEmpty()) {
                posted.remove(0).run();
            }
        }
    }

    private final MapPrefs prefs = new MapPrefs();
    private final FakeJar jar = new FakeJar();
    private final QueueMain main = new QueueMain();
    private final List<Boolean> results = new ArrayList<>();
    private final List<String> warnings = new ArrayList<>();

    private void purge() {
        ServerUrlSelection.purgeSwitchCookies("https://old.example", jar, main, 2500,
                (message, error) -> warnings.add(message), results::add);
    }

    @Test
    public void selectsFlavorDefaultWithoutOverride() {
        assertEquals(FLAVOR, ServerUrlSelection.selected(prefs, () -> FLAVOR));
        assertEquals("http://10.0.2.2:80", ServerUrlSelection.selected(prefs, () -> "http://10.0.2.2:80"));
    }

    @Test
    public void validOverrideWinsAndIsCanonicalized() {
        prefs.values.put(ServerUrlSelection.PREF_OVERRIDE, "https://Chosen.example:8443/");
        assertEquals("https://chosen.example:8443", ServerUrlSelection.selected(prefs, () -> FLAVOR));
    }

    @Test
    public void invalidOrUnreadableOverrideFallsBackToFlavor() {
        prefs.values.put(ServerUrlSelection.PREF_OVERRIDE, "http://invalid.example");
        assertEquals(FLAVOR, ServerUrlSelection.selected(prefs, () -> FLAVOR));
        prefs.unreadable = true;
        assertEquals(FLAVOR, ServerUrlSelection.selected(prefs, () -> FLAVOR));
    }

    @Test
    public void missingResourceAndContextFallBack() {
        assertEquals(ServerUrlResolver.FALLBACK_URL, ServerUrlSelection.flavorDefault(() -> {
            throw new IllegalArgumentException("missing resource");
        }));
        assertEquals(ServerUrlResolver.FALLBACK_URL, ServerUrlSelection.selected(prefs, () -> {
            throw new IllegalArgumentException("missing resource");
        }));
        assertNull("no context, no flavor default", ServerUrlSelection.flavorDefault(null));
        assertEquals(ServerUrlResolver.FALLBACK_URL, ServerUrlSelection.selected(null, null));
    }

    @Test
    public void saveOverridePersistsOrClears() {
        assertTrue(ServerUrlSelection.saveOverride(prefs, "https://chosen.example"));
        assertEquals("https://chosen.example", prefs.values.get(ServerUrlSelection.PREF_OVERRIDE));
        assertTrue(ServerUrlSelection.saveOverride(prefs, ""));
        assertFalse(prefs.values.containsKey(ServerUrlSelection.PREF_OVERRIDE));
        prefs.values.put(ServerUrlSelection.PREF_OVERRIDE, "https://chosen.example");
        assertTrue(ServerUrlSelection.saveOverride(prefs, null));
        assertFalse(prefs.values.containsKey(ServerUrlSelection.PREF_OVERRIDE));
        prefs.commitOk = false;
        assertFalse(ServerUrlSelection.saveOverride(prefs, "https://chosen.example"));
    }

    @Test
    public void switchingRemembersBothServersInFirstUseOrder() {
        assertEquals(List.of(FLAVOR), ServerUrlSelection.knownServers(prefs, () -> FLAVOR));
        assertTrue(ServerUrlSelection.saveSwitch(prefs, FLAVOR, "https://a.example"));
        assertTrue(ServerUrlSelection.saveSwitch(prefs, "https://a.example", "https://b.example:8443"));
        assertTrue(ServerUrlSelection.saveSwitch(prefs, "https://b.example:8443", "https://a.example"));
        assertEquals("https://a.example", ServerUrlSelection.selected(prefs, () -> FLAVOR));
        assertEquals(List.of(FLAVOR, "https://a.example", "https://b.example:8443"),
                ServerUrlSelection.knownServers(prefs, () -> FLAVOR));
    }

    @Test
    public void resetToDefaultKeepsTheServerLeftBehind() {
        prefs.values.put(ServerUrlSelection.PREF_OVERRIDE, "https://before-update.example");
        assertEquals("a server chosen before servers were remembered",
                List.of(FLAVOR, "https://before-update.example"),
                ServerUrlSelection.knownServers(prefs, () -> FLAVOR));
        assertTrue(ServerUrlSelection.saveSwitch(prefs, "https://before-update.example", null));
        assertEquals(FLAVOR, ServerUrlSelection.selected(prefs, () -> FLAVOR));
        assertEquals(List.of(FLAVOR, "https://before-update.example"),
                ServerUrlSelection.knownServers(prefs, () -> FLAVOR));
    }

    @Test
    public void httpDefaultIsListedButOnlyValidServersAreRemembered() {
        String emulator = "http://10.0.2.2:80";
        assertTrue(ServerUrlSelection.saveSwitch(prefs, emulator, "https://a.example"));
        assertEquals("https://a.example", prefs.values.get(ServerUrlSelection.PREF_REMEMBERED));
        assertEquals(List.of(emulator, "https://a.example"),
                ServerUrlSelection.knownServers(prefs, () -> emulator));
        prefs.values.put(ServerUrlSelection.PREF_REMEMBERED, "junk\n\nhttps://a.example");
        assertEquals(List.of(emulator, "https://a.example"),
                ServerUrlSelection.knownServers(prefs, () -> emulator));
    }

    @Test
    public void failedSwitchRemembersNothingAndUnreadablePrefsListDefault() {
        prefs.commitOk = false;
        assertFalse(ServerUrlSelection.saveSwitch(prefs, FLAVOR, "https://a.example"));
        assertEquals(List.of(FLAVOR), ServerUrlSelection.knownServers(prefs, () -> FLAVOR));
        prefs.unreadable = true;
        assertEquals(List.of(FLAVOR), ServerUrlSelection.knownServers(prefs, () -> FLAVOR));
    }

    @Test
    public void forgottenServerLeavesTheListUntilUsedAgain() {
        ServerUrlSelection.saveSwitch(prefs, FLAVOR, "https://a.example");
        ServerUrlSelection.saveSwitch(prefs, "https://a.example", "https://b.example");
        assertTrue(ServerUrlSelection.forget(prefs, "https://a.example"));
        assertEquals(List.of(FLAVOR, "https://b.example"),
                ServerUrlSelection.knownServers(prefs, () -> FLAVOR));
        assertEquals("selection untouched", "https://b.example",
                ServerUrlSelection.selected(prefs, () -> FLAVOR));
        ServerUrlSelection.saveSwitch(prefs, "https://b.example", "https://a.example");
        assertEquals(List.of(FLAVOR, "https://b.example", "https://a.example"),
                ServerUrlSelection.knownServers(prefs, () -> FLAVOR));
    }

    @Test
    public void forgetReportsFailedSave() {
        ServerUrlSelection.saveSwitch(prefs, FLAVOR, "https://a.example");
        ServerUrlSelection.saveSwitch(prefs, "https://a.example", null);
        prefs.commitOk = false;
        assertFalse(ServerUrlSelection.forget(prefs, "https://a.example"));
        assertEquals(List.of(FLAVOR, "https://a.example"),
                ServerUrlSelection.knownServers(prefs, () -> FLAVOR));
    }

    @Test
    public void defaultAndSelectedServersAreNotRemovable() {
        ServerUrlSelection.saveSwitch(prefs, FLAVOR, "https://a.example");
        ServerUrlSelection.saveSwitch(prefs, "https://a.example", "https://b.example");
        assertFalse(ServerUrlSelection.removable(prefs, () -> FLAVOR, FLAVOR));
        assertFalse(ServerUrlSelection.removable(prefs, () -> FLAVOR, "https://b.example"));
        assertTrue(ServerUrlSelection.removable(prefs, () -> FLAVOR, "https://a.example"));
    }

    @Test
    public void storeReportsFailedSave() {
        int[] failures = {0};
        ServerUrlSetting.Store store = ServerUrlSelection.store(prefs, () -> failures[0]++);
        store.save("https://chosen.example");
        assertEquals("https://chosen.example", store.saved());
        assertEquals(0, failures[0]);
        prefs.commitOk = false;
        store.save("https://other.example");
        assertEquals(1, failures[0]);
        assertNull(ServerUrlSelection.store(null, () -> { }));
    }

    @Test
    public void switchCookieNamesAreUniqueAndScoped() {
        assertEquals(List.of("session", "remember-alice", "enc_key-alice"),
                ServerUrlSelection.switchCookieNames(
                        "session=S; remember-alice=A; enc_key-alice=K; csrf=C; other=V; session=S"));
        assertTrue(ServerUrlSelection.switchCookieNames("csrf=C; theme=dark").isEmpty());
        assertTrue(ServerUrlSelection.switchCookieNames(null).isEmpty());
        assertTrue(ServerUrlSelection.switchCookieNames("").isEmpty());
    }

    @Test
    public void acknowledgedPurgeExpiresOnlySwitchCookiesThenFlushes() {
        jar.header = "session=S; remember-alice=A; enc_key-alice=K; csrf=C; other=V; session=S";
        purge();
        assertEquals(List.of(
                "https://old.example " + CredentialCookies.expiredCookieValue("session"),
                "https://old.example " + CredentialCookies.expiredCookieValue("remember-alice"),
                "https://old.example " + CredentialCookies.expiredCookieValue("enc_key-alice")),
                jar.expired);
        assertEquals(1, jar.flushes);
        assertEquals(1, jar.removeExpired);
        assertTrue("delivery is posted, never inline", results.isEmpty());
        main.drain();
        assertEquals(List.of(true), results);
        main.delayed.get(0).run();
        main.drain();
        assertEquals("fallback after success does not deliver again", List.of(true), results);
    }

    @Test
    public void rejectedExpiryFailsClosed() {
        jar.header = "session=S";
        jar.acknowledge = false;
        purge();
        main.drain();
        assertEquals(List.of(false), results);
    }

    @Test
    public void unacknowledgedExpiryFailsAtFallback() {
        jar.header = "session=S; remember-a=1";
        jar.acknowledge = null;
        purge();
        main.drain();
        assertTrue(results.isEmpty());
        main.delayed.get(0).run();
        main.drain();
        assertEquals(List.of(false), results);
        assertEquals(1, jar.flushes);
        jar.unacknowledged.forEach(ack -> ack.accept(true));
        main.drain();
        assertEquals("late acknowledgements do not deliver again", List.of(false), results);
    }

    @Test
    public void noSwitchCookiesSucceedsWithoutExpiring() {
        jar.header = "csrf=C";
        purge();
        main.drain();
        assertEquals(List.of(true), results);
        assertTrue("unrelated cookies survive", jar.expired.isEmpty());
        assertEquals(0, jar.flushes);
    }

    @Test
    public void unreadableJarFailsClosed() {
        jar.throwOnRead = true;
        purge();
        main.drain();
        assertEquals(List.of(false), results);
        assertEquals(List.of("switch cookie scan failed"), warnings);
    }
}
