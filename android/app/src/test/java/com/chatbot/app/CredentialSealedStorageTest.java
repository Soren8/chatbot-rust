package com.chatbot.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Sealed-cookie storage (MOD014): per-account CredentialCookies naming, parsing and formats. */
public final class CredentialSealedStorageTest {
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
                CredentialCookies.injectCookieValue("remember-alice", "A1", "http://10.0.2.2:80"));
        assertEquals("https origins keep the Secure attribute the server sets",
                "enc_key-alice=K1; Path=/; SameSite=Strict; HttpOnly; Secure",
                CredentialCookies.injectCookieValue("enc_key-alice", "K1",
                        "https://desktop-1.example.ts.net"));
        assertEquals("scheme match is case-insensitive",
                "remember-alice=A1; Path=/; SameSite=Strict; HttpOnly; Secure",
                CredentialCookies.injectCookieValue("remember-alice", "A1", "HTTPS://Host.example"));
        assertEquals("plain-http origins cannot store Secure cookies",
                "remember-alice=A1; Path=/; SameSite=Strict; HttpOnly",
                CredentialCookies.injectCookieValue("remember-alice", "A1", "http://lan-host:8080"));
        assertEquals("expiry format must match purge path",
                "enc_key-alice=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
                CredentialCookies.expiredCookieValue("enc_key-alice"));
    }
}
