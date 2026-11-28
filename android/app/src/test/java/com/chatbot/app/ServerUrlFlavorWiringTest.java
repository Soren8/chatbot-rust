package com.chatbot.app;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.Map;
import org.junit.Test;

/**
 * The build flavor is the single native origin authority: build.gradle
 * projects capacitor.config.json serverUrls into the server_url resource and
 * every native caller reads only that resource through ServerUrlResolver or
 * ServerUrlSettingStore (which applies the persisted override).
 */
public class ServerUrlFlavorWiringTest {
    private static final String EMULATOR_URL = "http://10.0.2.2:80";
    private static final String PHYSICAL_URL = "https://desktop-1.tailfc0df0.ts.net";
    private static final String APP = "android/app/src/main/java/com/chatbot/app/";

    @Test
    public void gradleProjectsFlavorUrlsFromSharedConfig() {
        String gradle = SourceFiles.read("android/app/build.gradle");
        for (String flavor : new String[] {"emulator", "physical"}) {
            assertTrue("android/app/build.gradle must define the `" + flavor + "` product flavor",
                    gradle.contains(flavor));
            assertTrue("android/app/build.gradle must project server_url per flavor from the shared "
                            + "capacitor.config.json serverUrls (single source of truth)",
                    gradle.contains("serverUrls") && gradle.contains("capacitor.config.json"));
        }
        assertTrue("each flavor must generate the server_url resource the native code reads",
                gradle.contains("resValue \"string\", \"server_url\""));
        for (String literal : new String[] {EMULATOR_URL, PHYSICAL_URL}) {
            assertFalse("android/app/build.gradle must not hardcode endpoint literals (`" + literal
                            + "` lives only in capacitor.config.json; flavors project it)",
                    gradle.contains(literal));
        }
    }

    @Test
    public void nativeOriginIsFlavorCanonicalNotBridge() {
        String resolver = SourceFiles.read(APP + "util/ServerUrlResolver.java");
        for (String token : new String[] {
                "package com.chatbot.app.util;",
                "resolveCanonical",
                "normalizeResource",
                "FALLBACK_URL",
                "private static boolean isNonEmpty",
        }) {
            assertTrue("ServerUrlResolver must expose `" + token + "` for the single flavor authority",
                    resolver.contains(token));
        }
        for (String banned : new String[] {
                "resolveBridgeAware",
                "resolveCarResource",
                "CANONICAL_ORIGIN_DECISION",
                "UNRESOLVED",
                "getServerUrl",
                "getBridge",
                "public static boolean isNonEmpty",
                "import android",
        }) {
            assertFalse("ServerUrlResolver must not contain `" + banned + "`: the flavor resource is the only "
                            + "input, never the Bridge/Config URL, and only the canonical accessors are exposed",
                    resolver.contains(banned));
        }
    }

    @Test
    public void allNativeConsumersReadOnlyTheFlavorResource() {
        String mainActivity = SourceFiles.read(APP + "MainActivity.java");
        String secureKeyPlugin = SourceFiles.read(APP + "NativeSecureKey/NativeSecureKeyPlugin.java");
        String clientLogReporter = SourceFiles.read(APP + "util/ClientLogReporter.java");
        String voiceScreen = SourceFiles.read(APP + "car/VoiceScreen.java");
        String settingStore = SourceFiles.read(APP + "util/ServerUrlSettingStore.java");
        Map<String, String> allConsumers = Map.of(
                "MainActivity", mainActivity,
                "NativeSecureKeyPlugin", secureKeyPlugin,
                "ClientLogReporter", clientLogReporter,
                "VoiceScreen", voiceScreen,
                "ServerUrlSettingStore", settingStore);
        allConsumers.forEach((name, src) -> {
            assertFalse(name + " must never read Bridge.getServerUrl()/CapConfig URL: "
                    + "build flavor always has precedence", src.contains("getServerUrl"));
            assertFalse(name + " must not hardcode endpoint literals; the flavor resource carries them "
                            + "(ServerUrlResolver keeps only the localhost last-resort fallback)",
                    src.contains("10.0.2.2") || src.contains("tailfc0df0"));
        });
        Map.of("ClientLogReporter", clientLogReporter,
                "VoiceScreen", voiceScreen,
                "ServerUrlSettingStore", settingStore).forEach((name, src) ->
                assertTrue(name + " must read the flavor server_url resource",
                        src.contains("R.string.server_url")));
        assertTrue("shared store must resolve the flavor resource through the canonical resolver",
                settingStore.contains(
                        "ServerUrlResolver.resolveCanonical(context.getString(R.string.server_url))"));
        assertTrue("shared store must select the persisted override over the flavor default",
                settingStore.contains(
                        "ServerUrlSetting.selected(store(context), flavorDefault(context))"));
        assertTrue("MainActivity must pin the CapConfig WebView origin to the flavor resource",
                mainActivity.contains("setServerUrl"));
        Map.of("MainActivity", mainActivity, "NativeSecureKeyPlugin", secureKeyPlugin)
                .forEach((name, src) -> assertTrue(name + " must select the validated override over the "
                                + "canonical flavor origin via the shared store",
                        src.contains("ServerUrlSettingStore.selected(")
                                && src.contains("ServerUrlSettingStore.flavorDefault(")));
        assertTrue("ClientLogReporter must normalize the flavor resource via the shared resolver",
                clientLogReporter.contains("ServerUrlResolver.normalizeResource"));
        assertTrue("ClientLogReporter must keep its debug-only gate; origin work changes no behavior",
                clientLogReporter.contains("BuildConfig.DEBUG"));
        assertTrue("car VoiceScreen must use the canonical flavor origin (car context has no Bridge)",
                voiceScreen.contains("ServerUrlResolver.resolveCanonical"));
    }

    /** Real selection entry point against minimal framework doubles. */
    @Test
    public void serverSettingStoreSelectionRunsOnShippedJava() {
        ForkedJavaHarness.run("ServerUrlSettingStoreSelectionTest", java.util.List.of(), Map.of(
                "Context.java", """
                        package android.content;
                        public abstract class Context {
                            public static final int MODE_PRIVATE = 0;
                            public Context getApplicationContext() { return this; }
                            public abstract String getString(int id);
                            public abstract SharedPreferences getSharedPreferences(String name, int mode);
                        }
                        """,
                "SharedPreferences.java", """
                        package android.content;
                        import java.util.Map;
                        public interface SharedPreferences {
                            String getString(String key, String defaultValue);
                            Map<String, ?> getAll();
                            Editor edit();
                            interface Editor {
                                Editor remove(String key);
                                Editor putString(String key, String value);
                                boolean commit();
                            }
                        }
                        """,
                "Handler.java", """
                        package android.os;
                        public class Handler {
                            public Handler(Looper looper) {}
                            public void post(Runnable action) { action.run(); }
                            public void postDelayed(Runnable action, long delay) {}
                        }
                        """,
                "Looper.java", """
                        package android.os;
                        public class Looper { public static Looper getMainLooper() { return null; } }
                        """,
                "ValueCallback.java", """
                        package android.webkit;
                        public interface ValueCallback<T> { void onReceiveValue(T value); }
                        """,
                "CookieManager.java", """
                        package android.webkit;
                        public class CookieManager {
                            private static final CookieManager INSTANCE = new CookieManager();
                            public String header;
                            public final java.util.List<String> expired = new java.util.ArrayList<>();
                            public boolean acknowledge = true;
                            public int flushes;
                            public static CookieManager getInstance() { return INSTANCE; }
                            public String getCookie(String origin) { return header; }
                            public void setCookie(String origin, String value, ValueCallback<Boolean> done) {
                                expired.add(origin + " " + value);
                                done.onReceiveValue(acknowledge);
                            }
                            public void removeExpiredCookie() {}
                            public void flush() { flushes++; }
                        }
                        """,
                "Log.java", """
                        package android.util;
                        public class Log {
                            public static int w(String tag, String text) { return 0; }
                            public static int w(String tag, String text, Throwable error) { return 0; }
                        }
                        """,
                "R.java", """
                        package com.chatbot.app;
                        public class R { public static class string { public static final int server_url = 1; } }
                        """,
                "ServerUrlSettingStoreSelectionTest.java", """
                        import android.content.Context;
                        import android.content.SharedPreferences;
                        import android.webkit.CookieManager;
                        import com.chatbot.app.util.ServerUrlResolver;
                        import com.chatbot.app.util.ServerUrlSettingStore;

                        public class ServerUrlSettingStoreSelectionTest {
                            static class TestContext extends Context {
                                String resource, override;
                                boolean missing;
                                TestContext(String resource, String override) {
                                    this.resource = resource;
                                    this.override = override;
                                }
                                @Override public String getString(int id) {
                                    if (missing) throw new IllegalArgumentException("missing resource");
                                    return resource;
                                }
                                @Override public SharedPreferences getSharedPreferences(String name, int mode) {
                                    return new SharedPreferences() {
                                        @Override public String getString(String key, String fallback) { return override; }
                                        @Override public java.util.Map<String, ?> getAll() { return java.util.Map.of(); }
                                        @Override public Editor edit() { throw new AssertionError("selection must not write"); }
                                    };
                                }
                            }
                            static void expect(String expected, String actual) {
                                if (!expected.equals(actual)) throw new AssertionError(expected + " != " + actual);
                            }
                            public static void main(String[] args) {
                                TestContext emulator = new TestContext("http://10.0.2.2:80", null);
                                TestContext physical = new TestContext("https://physical.example", null);
                                expect(emulator.resource, ServerUrlSettingStore.selected(emulator));
                                expect(physical.resource, ServerUrlSettingStore.selected(physical));
                                emulator.missing = true;
                                expect(ServerUrlResolver.FALLBACK_URL, ServerUrlSettingStore.flavorDefault(emulator));
                                expect(ServerUrlResolver.FALLBACK_URL, ServerUrlSettingStore.selected(emulator));
                                physical.override = "http://invalid.example";
                                expect(physical.resource, ServerUrlSettingStore.selected(physical));
                                physical.override = "https://chosen.example:8443/";
                                expect("https://chosen.example:8443", ServerUrlSettingStore.selected(physical));
                                expect(ServerUrlResolver.FALLBACK_URL, ServerUrlSettingStore.selected(null));
                                if (ServerUrlSettingStore.flavorDefault(null) != null) throw new AssertionError("null context default");

                                CookieManager jar = CookieManager.getInstance();
                                jar.header = "session=S; remember-alice=A; enc_key-alice=K; csrf=C; other=V; session=S";
                                ServerUrlSettingStore.purgeSwitchCookiesAsync("https://old.example", ok -> {
                                    if (!ok) throw new AssertionError("acknowledged purge must succeed");
                                });
                                if (jar.expired.size() != 3) throw new AssertionError("only unique switch cookies expire: " + jar.expired);
                                for (String name : new String[]{"session", "remember-alice", "enc_key-alice"}) {
                                    if (!jar.expired.contains("https://old.example "
                                            + com.chatbot.app.CredentialCookies.expiredCookieValue(name))) {
                                        throw new AssertionError("missing expiry: " + name);
                                    }
                                }
                                if (jar.flushes != 1) throw new AssertionError("purge must flush");
                                jar.expired.clear();
                                jar.acknowledge = false;
                                jar.header = "session=S";
                                ServerUrlSettingStore.purgeSwitchCookiesAsync("https://old.example", ok -> {
                                    if (ok) throw new AssertionError("rejected expiry must fail closed");
                                });
                                jar.expired.clear();
                                jar.header = "csrf=C";
                                ServerUrlSettingStore.purgeSwitchCookiesAsync("https://old.example", ok -> {
                                    if (!ok) throw new AssertionError("no switch cookies must succeed");
                                });
                                if (!jar.expired.isEmpty()) throw new AssertionError("unrelated cookies must survive");
                            }
                        }
                        """),
                APP + "util/ServerUrlResolver.java",
                APP + "util/ServerUrlSetting.java",
                APP + "util/ServerUrlSettingStore.java",
                APP + "NativeSecureKey/CredentialCookies.java");
    }
}
