package com.chatbot.app;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.webkit.CookieManager;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Sends an explicit approval decision selected by the user in a notification. */
public final class ApprovalNotificationReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        String thread = intent.getStringExtra("thread");
        String request = intent.getStringExtra("request");
        String origin = intent.getStringExtra("origin");
        boolean approve = intent.getBooleanExtra("approve", false);
        if (thread == null || request == null || origin == null) return;
        String cookie = CookieManager.getInstance().getCookie(origin);
        if (cookie == null || cookie.isEmpty()) return;
        Executors.newSingleThreadExecutor().execute(() -> decide(origin, cookie, thread, request, approve));
    }

    private static void decide(String origin, String cookie, String thread, String request, boolean approve) {
        try {
            HttpURLConnection page = (HttpURLConnection) new URL(origin + "/").openConnection();
            page.setRequestProperty("Cookie", cookie);
            String csrf;
            try {
                String html = ApprovalNotificationPoller.read(page.getInputStream());
                Matcher matcher = Pattern.compile("<meta name=\"csrf-token\" content=\"([^\"]+)\"").matcher(html);
                if (!matcher.find()) return;
                csrf = matcher.group(1);
            } finally { page.disconnect(); }
            String path = "/threads/" + encode(thread) + "/approvals/" + encode(request);
            HttpURLConnection connection = (HttpURLConnection) new URL(origin + path).openConnection();
            connection.setRequestMethod("POST");
            connection.setDoOutput(true);
            connection.setRequestProperty("Cookie", cookie);
            connection.setRequestProperty("X-CSRF-Token", csrf);
            connection.setRequestProperty("Idempotency-Key", UUID.randomUUID().toString());
            connection.setRequestProperty("Content-Type", "application/json");
            byte[] body = (approve ? "{\"decision\":\"approved\"}" : "{\"decision\":{\"denied\":{}}}").getBytes("UTF-8");
            try (OutputStream out = connection.getOutputStream()) { out.write(body); }
            try { connection.getResponseCode(); } finally { connection.disconnect(); }
        } catch (Exception ignored) { }
    }

    private static String encode(String value) throws Exception {
        return java.net.URLEncoder.encode(value, "UTF-8").replace("+", "%20");
    }
}
