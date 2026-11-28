package com.chatbot.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import javax.xml.parsers.DocumentBuilderFactory;

import org.junit.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

/**
 * Manifest facts the OS enforces and the JVM cannot execute, checked
 * structurally on the parsed {@code AndroidManifest.xml}.
 */
public class ManifestContractTest {
    private static final String ANDROID = "http://schemas.android.com/apk/res/android";

    private static Document manifest() throws Exception {
        File dir = new File(System.getProperty("user.dir")).getAbsoluteFile();
        for (; dir != null; dir = dir.getParentFile()) {
            for (String relative : new String[] {
                    "src/main/AndroidManifest.xml", "android/app/src/main/AndroidManifest.xml"}) {
                File file = new File(dir, relative);
                if (file.isFile()) {
                    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
                    factory.setNamespaceAware(true);
                    return factory.newDocumentBuilder().parse(file);
                }
            }
        }
        throw new AssertionError("AndroidManifest.xml not found from " + System.getProperty("user.dir"));
    }

    private static List<Element> children(Element parent, String tag) {
        List<Element> out = new ArrayList<>();
        NodeList nodes = parent.getChildNodes();
        for (int i = 0; i < nodes.getLength(); i++) {
            Node node = nodes.item(i);
            if (node instanceof Element && tag.equals(((Element) node).getTagName())) {
                out.add((Element) node);
            }
        }
        return out;
    }

    private static String attr(Element element, String name) {
        return element.hasAttributeNS(ANDROID, name) ? element.getAttributeNS(ANDROID, name) : null;
    }

    private static Element activity(Document doc, String name) {
        NodeList activities = doc.getElementsByTagName("activity");
        for (int i = 0; i < activities.getLength(); i++) {
            Element element = (Element) activities.item(i);
            if (name.equals(attr(element, "name"))) {
                return element;
            }
        }
        throw new AssertionError("activity not declared: " + name);
    }

    private static Set<String> values(Element filter, String tag, String attribute) {
        Set<String> out = new TreeSet<>();
        for (Element element : children(filter, tag)) {
            String value = attr(element, attribute);
            if (value != null) {
                out.add(value);
            }
        }
        return out;
    }

    @Test
    public void signInCallbackIsVerifiedHttpsAppLinkOnExactPaths() throws Exception {
        Element main = activity(manifest(), ".MainActivity");
        Element appLink = null;
        for (Element filter : children(main, "intent-filter")) {
            if ("true".equals(attr(filter, "autoVerify"))) {
                assertEquals("one verified App Link filter", null, appLink);
                appLink = filter;
            }
        }
        assertNotNull("MainActivity declares a verified App Link filter", appLink);
        assertEquals(Set.of("android.intent.action.VIEW"), values(appLink, "action", "name"));
        assertEquals(Set.of("android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"),
                values(appLink, "category", "name"));
        assertEquals(Set.of("https"), values(appLink, "data", "scheme"));
        assertEquals(Set.of("${iapCallbackHost}"), values(appLink, "data", "host"));
        assertEquals(Set.of("/oauth2/google/callback", "/oauth2/github/callback"),
                values(appLink, "data", "path"));
        assertEquals("no prefix or pattern widens the callback match", Set.of(),
                values(appLink, "data", "pathPrefix"));
        assertEquals(Set.of(), values(appLink, "data", "pathPattern"));
        assertEquals(Set.of(), values(appLink, "data", "pathAdvancedPattern"));
    }

    @Test
    public void noCustomUrlSchemeAnyAppCouldClaim() throws Exception {
        NodeList data = manifest().getElementsByTagName("data");
        for (int i = 0; i < data.getLength(); i++) {
            String scheme = attr((Element) data.item(i), "scheme");
            assertTrue("custom scheme declared: " + scheme, scheme == null || "https".equals(scheme));
        }
    }

    @Test
    public void serverSettingsScreenIsPrivateAndResizesForKeyboard() throws Exception {
        Element settings = activity(manifest(), ".ServerSettingsActivity");
        assertEquals("only MainActivity may open the server switch", "false", attr(settings, "exported"));
        assertEquals("adjustResize", attr(settings, "windowSoftInputMode"));
        assertTrue("no intent filter exposes it", children(settings, "intent-filter").isEmpty());
    }

    private static Element component(Document doc, String tag, String name) {
        NodeList nodes = doc.getElementsByTagName(tag);
        for (int i = 0; i < nodes.getLength(); i++) {
            Element element = (Element) nodes.item(i);
            if (name.equals(attr(element, "name"))) {
                return element;
            }
        }
        throw new AssertionError(tag + " not declared: " + name);
    }

    private static Set<String> usesPermissions(Document doc) {
        return values(doc.getDocumentElement(), "uses-permission", "name");
    }

    @Test
    public void voiceModeScreenOffServiceIsPrivateMicrophoneTypeOnly() throws Exception {
        Document doc = manifest();
        Element service = component(doc, "service", ".audio.VoiceModeForegroundService");
        assertEquals("false", attr(service, "exported"));
        assertEquals("a fake mediaPlayback type is dropped on GrapheneOS/AOSP without real USAGE_MEDIA",
                "microphone", attr(service, "foregroundServiceType"));
        assertTrue(children(service, "intent-filter").isEmpty());

        Element stop = component(doc, "receiver", ".audio.VoiceModeStopReceiver");
        assertEquals("lock-screen Stop is reachable only through our PendingIntent",
                "false", attr(stop, "exported"));
        assertTrue(children(stop, "intent-filter").isEmpty());
    }

    @Test
    public void voiceModeDeclaresThePermissionsItsPlatformCallsNeed() throws Exception {
        Set<String> permissions = usesPermissions(manifest());
        for (String required : new String[] {
                "android.permission.RECORD_AUDIO",
                "android.permission.MODIFY_AUDIO_SETTINGS",
                "android.permission.WAKE_LOCK",
                "android.permission.FOREGROUND_SERVICE",
                "android.permission.FOREGROUND_SERVICE_MICROPHONE",
                "android.permission.POST_NOTIFICATIONS",
                "android.permission.CHANGE_NETWORK_STATE",
                "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"}) {
            assertTrue("missing " + required, permissions.contains(required));
        }
        assertTrue("no media-playback foreground type is requested",
                !permissions.contains("android.permission.FOREGROUND_SERVICE_MEDIA_PLAYBACK"));
    }
}
