package com.chatbot.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * Sealed-cookie storage (MOD014): CredentialCookies behaviour runs on the JVM;
 * SealedCredentialPayload's exact legacy org.json behaviour and the plugin's
 * platform boundary are pinned by source, since android.jar's org.json is a stub.
 */
public final class CredentialSealedStorageTest {
    private static final String PLUGIN = SourceFiles.read(
            "android/app/src/main/java/com/chatbot/app/NativeSecureKey/NativeSecureKeyPlugin.java");
    private static final String COOKIES = SourceFiles.read(
            "android/app/src/main/java/com/chatbot/app/NativeSecureKey/CredentialCookies.java");
    private static final String PAYLOAD = SourceFiles.read(
            "android/app/src/main/java/com/chatbot/app/NativeSecureKey/SealedCredentialPayload.java");

    @Test
    public void cookieNamesArePerAccount() {
        assertEquals("remember cookie must be per-account",
                "remember-alice", CredentialCookies.rememberCookieName("alice"));
        assertEquals("enc-key cookie must be per-account",
                "enc_key-alice", CredentialCookies.encKeyCookieName("alice"));
    }

    @Test
    public void parseReadsOnlyPerAccountCookies() {
        String header = "remember-alice=A1; enc_key-alice=K1; "
                + "remember-bob=B2; enc_key-bob=K2; "
                + "remember=G; enc_key=GKEY; session=S";
        CredentialCookies.ParsedCredentials parsed =
                CredentialCookies.parseSealedCookieHeader(header, "alice");
        assertEquals("alice remember must parse", "A1", parsed.remember);
        assertEquals("alice enc-key must parse", "K1", parsed.encKey);

        CredentialCookies.ParsedCredentials bob =
                CredentialCookies.parseSealedCookieHeader(header, "bob");
        assertEquals("bob remember must parse", "B2", bob.remember);
        assertEquals("bob enc-key must parse", "K2", bob.encKey);
    }

    @Test
    public void parseIgnoresGenericCookiesWhenSealing() {
        String header = "remember=G; enc_key=GKEY";
        CredentialCookies.ParsedCredentials parsed =
                CredentialCookies.parseSealedCookieHeader(header, "alice");
        assertNull("generic remember must not attribute", parsed.remember);
        assertNull("generic enc-key must not attribute", parsed.encKey);
        assertNull("null header must parse to nulls",
                CredentialCookies.parseSealedCookieHeader(null, "alice").remember);
    }

    @Test
    public void credentialCookieClassification() {
        assertTrue("remember purges", CredentialCookies.isCredentialCookie("remember-alice"));
        assertTrue("enc_key purges", CredentialCookies.isCredentialCookie("enc_key-alice"));
        assertTrue("last-used remember purges", CredentialCookies.isCredentialCookie("remember"));
        assertTrue("last-used enc_key purges", CredentialCookies.isCredentialCookie("enc_key"));
        assertFalse("session survives", CredentialCookies.isCredentialCookie("session"));
        assertFalse("csrf survives", CredentialCookies.isCredentialCookie("csrf_token"));
        assertFalse("null survives", CredentialCookies.isCredentialCookie(null));
    }

    @Test
    public void injectionAndExpiryFormats() {
        assertEquals("injection format must match unlock path",
                "remember-alice=A1; Path=/; SameSite=Strict; HttpOnly",
                CredentialCookies.injectCookieValue("remember-alice", "A1"));
        assertEquals("expiry format must match purge path",
                "enc_key-alice=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
                CredentialCookies.expiredCookieValue("enc_key-alice"));
    }

    /** The pure cookie helper stays platform-independent; the payload owner is the single place allowed to reach org.json. */
    @Test
    public void sealedStorageHelpersOwnExactBoundaries() {
        assertTrue("CredentialCookies must stay in the plugin package",
                COOKIES.contains("package com.chatbot.app;"));
        for (String forbidden : new String[] {
                "android.", "CookieManager", "Biometric", "Capacitor", "KeyStore", "Cipher",
                "GCMParameterSpec", "org.json", "JSONObject", "resolveServerUrl", "getServerUrl"}) {
            assertFalse("CredentialCookies must not reach " + forbidden, COOKIES.contains(forbidden));
        }
        for (String marker : new String[] {
                "parseSealedCookieHeader", "injectCookieValue", "expiredCookieValue", "isCredentialCookie"}) {
            assertTrue("CredentialCookies must own " + marker, COOKIES.contains(marker));
        }
        assertTrue("SealedCredentialPayload must stay in the plugin package",
                PAYLOAD.contains("package com.chatbot.app;"));
        for (String marker : new String[] {
                "import org.json.JSONObject", "new JSONObject()", "new JSONObject(json)", "optString",
                "FIELD_ACCOUNT", "FIELD_REMEMBER", "FIELD_ENC_KEY"}) {
            assertTrue("payload owner must keep exact legacy org.json behavior; missing: " + marker,
                    PAYLOAD.contains(marker));
        }
        for (String reinvented : new String[] {"escape(", "unescape(", "fieldValue(", "String.format"}) {
            assertFalse("no custom JSON reinvention; payload must not contain " + reinvented,
                    PAYLOAD.contains(reinvented));
        }
        for (String forbidden : new String[] {
                "CookieManager", "Biometric", "Capacitor", "KeyStore", "Cipher", "resolveServerUrl"}) {
            assertFalse("payload codec must not reach " + forbidden, PAYLOAD.contains(forbidden));
        }
    }

    /** Key storage, keystore migration, PBKDF2, the biometric boundary and origin resolution stay in the plugin. */
    @Test
    public void pluginDelegatesSealedStorageKeepingKeyStorage() {
        for (String marker : new String[] {"CredentialCookies", "SealedCredentialPayload"}) {
            assertTrue("plugin must delegate sealed storage to " + marker, PLUGIN.contains(marker));
        }
        for (String marker : new String[] {
                "parseSealedCookieHeader", "injectCookieValue", "expiredCookieValue",
                "SealedCredentialPayload.encode", "SealedCredentialPayload.decode"}) {
            assertTrue("plugin must call sealed-storage helper " + marker, PLUGIN.contains(marker));
        }
        assertFalse("single JSON ownership lives in the payload helper, not the plugin",
                PLUGIN.contains("new JSONObject"));
        for (String legacy : new String[] {
                "storeKey", "deriveKeyFromPassword", "PBKDF2_ITERATIONS", "removeLegacyKeyIfPresent",
                "migrateFromV2IfNeeded", "getOrCreateKey"}) {
            assertTrue("key storage / migration / derivation must stay in the plugin; missing: " + legacy,
                    PLUGIN.contains(legacy));
        }
        assertFalse("Capacitor plugin must not export getKey", PLUGIN.contains("public void getKey(PluginCall"));
        assertTrue("cached and unwrapped keys must not be returned to page JS",
                !PLUGIN.contains("result.put(\"key\", cached)") && !PLUGIN.contains("result.put(\"key\", key)"));
        for (String boundary : new String[] {
                "promptForUnlock", "canPromptForBiometric", "BiometricPrompt", "resolveServerUrl"}) {
            assertTrue("platform boundary must stay in the plugin; missing: " + boundary, PLUGIN.contains(boundary));
        }
        assertFalse("seal must not fall back to the generic remember cookie", PLUGIN.contains("k.equals(\"remember\")"));
        assertFalse("seal must not fall back to the generic enc_key cookie", PLUGIN.contains("k.equals(\"enc_key\")"));
    }
}
