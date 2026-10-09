package com.chatbot.app;

import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;

import androidx.core.app.NotificationCompat;
import androidx.core.app.NotificationManagerCompat;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Polls pending requests only while the app activity is started. */
final class ApprovalNotificationPoller {
    private static final String CHANNEL = "agent_approvals";
    private static final int POLL_MS = 30_000;
    private final MainActivity activity;
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final ApprovalNotificationPolicy policy = new ApprovalNotificationPolicy();
    private final Map<Integer, String> active = new HashMap<>();
    private volatile boolean running;
    private final android.os.Handler handler = new android.os.Handler(android.os.Looper.getMainLooper());
    private final Runnable tick = new Runnable() {
        @Override public void run() {
            if (!running) return;
            executor.execute(() -> poll());
            handler.postDelayed(this, POLL_MS);
        }
    };

    ApprovalNotificationPoller(MainActivity activity) { this.activity = activity; }
    void start() {
        if (running) return;
        running = true;
        createChannel();
        handler.post(tick);
    }
    void stop() { running = false; handler.removeCallbacks(tick); }

    private void poll() {
        try {
            String origin = activity.approvalServerUrl();
            String cookie = android.webkit.CookieManager.getInstance().getCookie(origin);
            if (cookie == null || cookie.isEmpty()) return;
            JSONObject result = get(origin + "/requests", cookie);
            JSONArray requests = result.optJSONArray("requests");
            if (requests == null) requests = new JSONArray();
            Set<Integer> live = new HashSet<>();
            for (int i = 0; i < requests.length(); i++) {
                JSONObject request = requests.optJSONObject(i);
                if (request == null) continue;
                String id = request.optString("request_id", "");
                String thread = request.optString("thread_id", "");
                if (id.isEmpty() || thread.isEmpty()) continue;
                int notificationId = id.hashCode();
                live.add(notificationId);
                if (policy.shouldNotify(thread, id)) notifyRequest(thread, id, request, cookie, origin);
            }
            synchronized (active) {
                for (Integer id : new HashSet<>(active.keySet())) {
                    if (!live.contains(id)) {
                        String key = active.remove(id);
                        if (key != null) {
                            int split = key.indexOf(':');
                            if (split > 0) policy.resolved(key.substring(0, split), key.substring(split + 1));
                        }
                        NotificationManagerCompat.from(activity).cancel(id);
                    }
                }
            }
        } catch (Exception ignored) { }
    }

    private void notifyRequest(String thread, String requestId, JSONObject request, String cookie, String origin) {
        int id = requestId.hashCode();
        synchronized (active) { active.put(id, ApprovalNotificationPolicy.dedupeKey(thread, requestId)); }
        Intent open = new Intent(activity, MainActivity.class).putExtra(MainActivity.EXTRA_APPROVAL_THREAD, thread)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent content = PendingIntent.getActivity(activity, id, open, pendingFlags());
        NotificationCompat.Builder builder = new NotificationCompat.Builder(activity, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_notify_error)
                .setContentTitle("Agent needs approval")
                .setContentText("Open the app to review this request")
                .setContentIntent(content).setAutoCancel(true).setOnlyAlertOnce(true).setPriority(NotificationCompat.PRIORITY_DEFAULT);
        if (ApprovalNotificationPolicy.canDecide(request)) {
            builder.setContentText("An agent is waiting for approval")
                    .addAction(0, "Approve", action(thread, requestId, true, cookie, origin, id * 2))
                    .addAction(0, "Deny", action(thread, requestId, false, cookie, origin, id * 2 + 1));
        }
        NotificationManagerCompat.from(activity).notify(id, builder.build());
    }

    private PendingIntent action(String thread, String requestId, boolean approve, String cookie, String origin, int code) {
        Intent intent = new Intent(activity, ApprovalNotificationReceiver.class)
                .putExtra("thread", thread).putExtra("request", requestId).putExtra("approve", approve)
                .putExtra("origin", origin);
        return PendingIntent.getBroadcast(activity, code, intent, pendingFlags());
    }

    private int pendingFlags() {
        return PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
    }
    private void createChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationManager manager = (NotificationManager) activity.getSystemService(Context.NOTIFICATION_SERVICE);
            if (manager != null) manager.createNotificationChannel(new NotificationChannel(CHANNEL, "Agent approvals", NotificationManager.IMPORTANCE_DEFAULT));
        }
    }
    static JSONObject get(String address, String cookie) throws Exception {
        HttpURLConnection connection = (HttpURLConnection) new URL(address).openConnection();
        connection.setConnectTimeout(10000); connection.setReadTimeout(15000);
        connection.setRequestProperty("Cookie", cookie);
        try { return new JSONObject(read(connection.getInputStream())); }
        finally { connection.disconnect(); }
    }
    static String read(InputStream input) throws Exception {
        try (InputStream in = input; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096]; int n;
            while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
            return out.toString("UTF-8");
        }
    }
}
