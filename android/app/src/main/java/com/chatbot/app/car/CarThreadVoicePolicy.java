package com.chatbot.app.car;

import java.io.IOException;

/** Thread event cursor and voice-facing approval policy. */
public final class CarThreadVoicePolicy {
    private final String threadId;
    private long seq;
    private final StringBuilder threadText = new StringBuilder();
    private String pendingRequestId;
    private boolean deferredRequest;
    private boolean turnCompleted;

    private CarThreadVoicePolicy(String threadId) {
        if (threadId == null || !threadId.matches("[A-Za-z0-9_-]+")) {
            throw new IllegalArgumentException("Invalid thread id");
        }
        this.threadId = threadId;
    }

    public static CarThreadVoicePolicy forThread(String threadId) {
        return new CarThreadVoicePolicy(threadId);
    }

    public String applyThreadEvent(org.json.JSONObject event) throws IOException {
        org.json.JSONObject body = event.optJSONObject("body");
        if (body == null) {
            if ("heartbeat".equals(event.optString("type"))) return "";
            throw new IOException("Invalid thread event");
        }
        long next = event.optLong("seq", -1);
        String type = body.optString("type");
        if ("heartbeat".equals(type) || next <= seq) return "";
        if (next != seq + 1) throw new IOException("Thread replay gap");
        seq = next;
        if ("turn_completed".equals(type)) {
            turnCompleted = true;
            return "";
        }
        if ("turn_started".equals(type)) {
            turnCompleted = false;
            return "";
        }
        if ("item_completed".equals(type)) {
            org.json.JSONObject item = body.optJSONObject("item");
            if (item != null && "agent_message".equals(item.optString("type"))
                    && !"commentary".equals(item.optString("phase"))) {
                String value = item.optString("text", "");
                if (!value.isEmpty()) {
                    threadText.append(value);
                    return value;
                }
            }
        }
        if ("approval_requested".equals(type)) {
            org.json.JSONObject request = body.optJSONObject("request");
            if (request != null) return summarizeRequest(request);
        }
        if ("approval_resolved".equals(type)) {
            pendingRequestId = null;
            deferredRequest = false;
        }
        return "";
    }

    private String summarizeRequest(org.json.JSONObject request) {
        pendingRequestId = request.optString("id", null);
        deferredRequest = false;
        org.json.JSONObject kind = request.optJSONObject("kind");
        String type = kind == null ? "" : kind.optString("type");
        if ("network".equals(type)) {
            deferredRequest = true;
            return "I'll leave that for the phone.";
        }
        if ("patch".equals(type)) {
            org.json.JSONArray changes = kind.optJSONArray("changes");
            int changedLines = 0;
            if (changes != null) {
                for (int i = 0; i < changes.length(); i++) {
                    org.json.JSONObject change = changes.optJSONObject(i);
                    String diff = change == null ? "" : change.optString("unified_diff", "");
                    for (String line : diff.split("\\n")) {
                        if ((line.startsWith("+") && !line.startsWith("+++"))
                                || (line.startsWith("-") && !line.startsWith("---"))) changedLines++;
                    }
                }
            }
            if (changedLines > 20) {
                deferredRequest = true;
                return "I'll leave that for the phone.";
            }
            return "Codex wants to apply a change to this project.";
        }
        if ("exec".equals(type)) {
            org.json.JSONArray prefix = kind.optJSONArray("proposed_prefix");
            if (prefix != null && prefix.length() > 0) {
                deferredRequest = true;
                return "I'll leave that for the phone.";
            }
            org.json.JSONArray argv = kind.optJSONArray("argv");
            String command = argv == null || argv.length() == 0 ? "a command" : argv.optString(0);
            if (argv != null && argv.length() > 1) command += " " + argv.optString(1);
            String cwd = request.optString("cwd", kind.optString("cwd", ""));
            int slash = cwd.lastIndexOf('/');
            String project = slash >= 0 ? cwd.substring(slash + 1) : cwd;
            if (project.isEmpty()) project = "this project";
            return "Codex wants to run " + command + " in " + project + ".";
        }
        deferredRequest = true;
        return "I'll leave that for the phone.";
    }

    public boolean hasPendingRequest() { return pendingRequestId != null; }
    public boolean isDeferredRequest() { return deferredRequest; }
    public String pendingRequestId() { return pendingRequestId; }
    public void clearPendingRequest() { pendingRequestId = null; deferredRequest = false; }
    public void beginTurn() { turnCompleted = false; }
    public String threadText() { return threadText.toString(); }
    public boolean turnCompleted() { return turnCompleted; }
    public String eventsPath() { return "/threads/" + threadId + "/events?after_seq=" + seq; }
    public String approvalPath() { return "/threads/" + threadId + "/approvals/" + pendingRequestId; }
}
