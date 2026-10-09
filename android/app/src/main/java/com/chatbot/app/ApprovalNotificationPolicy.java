package com.chatbot.app;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.HashSet;
import java.util.Set;

/** Content-free approval notification decisions and in-process deduplication. */
public final class ApprovalNotificationPolicy {
    private final Set<String> seen = new HashSet<>();

    public ApprovalNotificationPolicy() {}

    public static boolean canDecide(JSONObject request) {
        if (request == null) return false;
        JSONObject kind = request.optJSONObject("kind");
        return kind != null && "exec".equals(kind.optString("type"));
    }

    public static boolean validPushData(String kind, String threadId, String requestId) {
        return "approval".equals(kind) && threadId != null && !threadId.isEmpty()
                && requestId != null && !requestId.isEmpty();
    }

    public static String dedupeKey(String threadId, String requestId) {
        return threadId + ":" + requestId;
    }

    public synchronized boolean shouldNotify(String threadId, String requestId) {
        return requestId != null && !requestId.isEmpty() && seen.add(dedupeKey(threadId, requestId));
    }

    public synchronized void resolved(String threadId, String requestId) {
        seen.remove(dedupeKey(threadId, requestId));
    }

    public static Set<String> pendingIds(JSONArray requests, String threadId) {
        Set<String> ids = new HashSet<>();
        if (requests == null) return ids;
        for (int i = 0; i < requests.length(); i++) {
            JSONObject request = requests.optJSONObject(i);
            if (request != null && threadId.equals(request.optString("thread_id"))) {
                String id = request.optString("request_id", "");
                if (!id.isEmpty()) ids.add(id);
            }
        }
        return ids;
    }
}
