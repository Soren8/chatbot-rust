package com.chatbot.app;

import android.content.Context;
import android.webkit.CookieManager;

import org.json.JSONObject;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Registers FCM tokens using the authenticated WebView session. */
final class DeviceTokenRegistrar {
    private static final ExecutorService EXECUTOR = Executors.newSingleThreadExecutor();
    private DeviceTokenRegistrar() {}

    static void register(Context context, String token) {
        if (token == null || token.isEmpty()) return;
        Context app = context.getApplicationContext();
        EXECUTOR.execute(() -> registerNow(app, token));
    }

    static void registerNow(Context context, String token) {
        try {
            String origin = ServerUrlSettingStore.selected(context);
            String cookie = CookieManager.getInstance().getCookie(origin);
            if (cookie == null || cookie.isEmpty()) return;
            HttpURLConnection page = (HttpURLConnection) new URL(origin + "/").openConnection();
            page.setConnectTimeout(10000); page.setReadTimeout(15000); page.setRequestProperty("Cookie", cookie);
            String csrf;
            try {
                String html = ApprovalNotificationPoller.read(page.getInputStream());
                java.util.regex.Matcher matcher = java.util.regex.Pattern
                        .compile("<meta name=\\\"csrf-token\\\" content=\\\"([^\\\"]+)\\\"").matcher(html);
                if (!matcher.find()) return;
                csrf = matcher.group(1);
            } finally { page.disconnect(); }
            HttpURLConnection connection = (HttpURLConnection) new URL(origin + "/devices").openConnection();
            connection.setRequestMethod("POST"); connection.setDoOutput(true);
            connection.setConnectTimeout(10000); connection.setReadTimeout(15000);
            connection.setRequestProperty("Cookie", cookie); connection.setRequestProperty("X-CSRF-Token", csrf);
            connection.setRequestProperty("Content-Type", "application/json");
            byte[] body = new JSONObject().put("platform", "android").put("token", token).toString().getBytes("UTF-8");
            try (OutputStream out = connection.getOutputStream()) { out.write(body); }
            try { connection.getResponseCode(); } finally { connection.disconnect(); }
        } catch (Exception ignored) { }
    }
}
