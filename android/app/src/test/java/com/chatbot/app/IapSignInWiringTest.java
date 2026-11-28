package com.chatbot.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.Locale;
import java.util.Map;
import org.junit.Test;

public class IapSignInWiringTest {
    private static final String MAIN_ACTIVITY_PATH =
            "android/app/src/main/java/com/chatbot/app/MainActivity.java";

    @Test
    public void iapCallbackAppLinkIsVerifiedHttpsOnFlavorHost() {
        String manifest = SourceFiles.read("android/app/src/main/AndroidManifest.xml");
        String mainActivity = SourceFiles.between(manifest, "android:name=\".MainActivity\"", "</activity>");
        String filter = SourceFiles.between(mainActivity,
                "<intent-filter android:autoVerify=\"true\">", "</intent-filter>");
        for (String required : new String[] {
                "<action android:name=\"android.intent.action.VIEW\" />",
                "<category android:name=\"android.intent.category.DEFAULT\" />",
                "<category android:name=\"android.intent.category.BROWSABLE\" />",
                "<data android:scheme=\"https\" android:host=\"${iapCallbackHost}\" />",
                "<data android:path=\"/oauth2/google/callback\" />",
                "<data android:path=\"/oauth2/github/callback\" />",
        }) {
            assertTrue("sign-in App Link filter must declare `" + required + "`", filter.contains(required));
        }
        assertFalse("sign-in App Link must match only the exact callback paths",
                filter.contains("pathPrefix") || filter.contains("pathPattern"));
        String marker = "android:scheme=\"";
        for (int i = manifest.indexOf(marker); i >= 0; i = manifest.indexOf(marker, i + 1)) {
            assertTrue("manifest must not declare a custom URL scheme: any app could claim it",
                    manifest.startsWith("https\"", i + marker.length()));
        }
    }

    @Test
    public void gradleDerivesIapCallbackHostPerFlavorFromSharedUrls() {
        String gradle = SourceFiles.read("android/app/build.gradle");
        int flavorsAt = gradle.indexOf("productFlavors {");
        assertTrue("android/app/build.gradle must define product flavors", flavorsAt >= 0);
        String flavors = gradle.substring(flavorsAt + "productFlavors {".length());
        for (String[] entry : new String[][] {
                {"emulator", "emulatorServerUrl"}, {"physical", "physicalServerUrl"},
        }) {
            String block = SourceFiles.between(flavors, entry[0] + " {", "}");
            assertTrue("`" + entry[0] + "` must derive iapCallbackHost from its shared server URL",
                    block.contains("manifestPlaceholders.put(\"iapCallbackHost\", iapCallbackHostFor("
                            + entry[1] + "))"));
        }
        assertTrue("callback host must be parsed from the https server URL, with a never-verifying host otherwise",
                gradle.contains("new URI(url)")
                        && gradle.contains("uri.scheme == 'https' && uri.host ? uri.host : 'iap-callback.invalid'"));
        for (String host : new String[] {"malakar.xyz", "ts.net", "chat."}) {
            assertFalse("android/app/build.gradle must not hardcode server hostnames (`" + host
                    + "`); CI rewrites capacitor.config.json", gradle.contains(host));
        }
    }

    @Test
    public void iapSignInRoutesStartAndCallbackThroughSharedMatchers() {
        String main = SourceFiles.read(MAIN_ACTIVITY_PATH);
        String client = SourceFiles.between(main,
                "public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {",
                "return super.shouldOverrideUrlLoading(view, request);");
        assertTrue("only main-frame start URLs on the selected origin may leave the WebView",
                client.contains("request.isForMainFrame()")
                        && client.contains("isSignInStart(request.getUrl().toString())")
                        && main.contains("private boolean isSignInStart(String url) {\n"
                                + "        return IapSignIn.isStartUrl(resolveServerUrl(), url);")
                        && client.contains("startSignIn(request.getUrl().toString());")
                        && client.contains("return true;"));
        String callback = SourceFiles.between(main,
                "private void handleSignInCallback(Intent intent) {", "private void finishSignIn(");
        int matcher = callback.indexOf("IapSignIn.isCallbackUrl(serverUrl, callbackUrl)");
        assertTrue("callback intents must pass the shared callback matcher", matcher >= 0);
        int pending = callback.indexOf("IapSignInFlow.consumePending(this)");
        assertTrue("callback intents require a fresh pending sign-in", pending >= 0);
        int complete = callback.indexOf("IapSignInFlow.complete(");
        assertTrue("callback completes natively", complete >= 0);
        assertTrue("callback must be matched and pending before completing",
                matcher < pending && pending < complete);
        assertEquals("the gated callback handler is the only completion path",
                1, main.split(java.util.regex.Pattern.quote("IapSignInFlow.complete("), -1).length - 1);
        assertFalse("completion must go through the gated flow", main.contains("IapSignIn.complete("));
        String newIntent = SourceFiles.between(main, "public void onNewIntent(Intent intent) {", "}");
        assertTrue("onNewIntent must keep Capacitor dispatch and handle the callback",
                newIntent.contains("super.onNewIntent(intent);")
                        && newIntent.contains("handleSignInCallback(intent);"));
        assertTrue("cold-start callback must be handled once, not again on activity recreation",
                main.contains("if (savedInstanceState == null) {\n"
                        + "            handleSignInCallback(getIntent());"));
    }

    @Test
    public void iapTransportSkipsRedirectsAndLogsNoUrlsOrCookies() {
        String flow = SourceFiles.read("android/app/src/main/java/com/chatbot/app/IapSignInFlow.java");
        assertTrue("sign-in transport must surface each redirect and its Set-Cookie headers",
                flow.contains("connection.setInstanceFollowRedirects(false);")
                        && !flow.contains("setInstanceFollowRedirects(true)"));
        assertTrue("transport must collect every Set-Cookie value and always disconnect",
                flow.contains("\"Set-Cookie\".equalsIgnoreCase(")
                        && flow.contains("connection.disconnect();"));
        String signIn = SourceFiles.between(SourceFiles.read(MAIN_ACTIVITY_PATH),
                "private void startSignIn(String startUrl) {", "protected void onActivityResult(");
        Map.of("IapSignInFlow", flow, "MainActivity sign-in", signIn).forEach((name, source) ->
                java.util.Arrays.stream(source.split("\n", -1))
                        .filter(l -> l.contains("FileLogger.log(") || l.contains("Log."))
                        .forEach(line -> {
                            String lower = line.toLowerCase(Locale.ROOT);
                            for (String sensitive : new String[] {
                                    "url", "cookie", "location", "getmessage", "+ next", ", e)",
                            }) {
                                assertFalse(name + " sign-in logs must stay coarse (" + sensitive + "): " + line,
                                        lower.contains(sensitive));
                            }
                        }));
    }
}
