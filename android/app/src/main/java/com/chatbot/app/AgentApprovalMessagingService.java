package com.chatbot.app;

import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;

import androidx.core.app.NotificationCompat;
import androidx.core.app.NotificationManagerCompat;

import com.google.firebase.messaging.FirebaseMessagingService;
import com.google.firebase.messaging.RemoteMessage;

/** Receives content-free approval events and refreshes this user's device registration. */
public final class AgentApprovalMessagingService extends FirebaseMessagingService {
    private static final String CHANNEL = "agent_approvals";

    @Override public void onMessageReceived(RemoteMessage message) {
        String kind = message.getData().get("kind");
        String thread = message.getData().get("thread_id");
        String request = message.getData().get("request_id");
        if (!ApprovalNotificationPolicy.validPushData(kind, thread, request)) return;
        createChannel();
        Intent open = new Intent(this, MainActivity.class)
                .putExtra(MainActivity.EXTRA_APPROVAL_THREAD, thread)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        int id = request.hashCode();
        PendingIntent content = PendingIntent.getActivity(this, id, open,
                PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0));
        NotificationCompat.Builder notification = new NotificationCompat.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_notify_error)
                .setContentTitle("Agent needs approval")
                .setContentText("Open the app to review this request")
                .setContentIntent(content).setAutoCancel(true).setOnlyAlertOnce(true)
                .setPriority(NotificationCompat.PRIORITY_DEFAULT);
        NotificationManagerCompat.from(this).notify(id, notification.build());
    }

    @Override public void onNewToken(String token) {
        super.onNewToken(token);
        DeviceTokenRegistrar.register(getApplicationContext(), token);
    }

    private void createChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationManager manager = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (manager != null) manager.createNotificationChannel(new NotificationChannel(CHANNEL, "Agent approvals", NotificationManager.IMPORTANCE_DEFAULT));
        }
    }
}
