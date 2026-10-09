package com.chatbot.app.car;

import java.io.IOException;

/** Contiguous event cursor shared by admission and reconnect views. */
public final class DurableVoiceProtocol {
    private final String generationId;
    private final String threadId;
    private boolean threadMode;
    private long seq;
    private boolean saved;
    private final StringBuilder text = new StringBuilder();
    private final StringBuilder threadText = new StringBuilder();
    private String pendingRequestId;
    private boolean deferredRequest;
    private boolean turnCompleted;

    public interface Admission<T> { T send(String key) throws IOException; }
    public interface Sleeper { void sleep(long ms) throws IOException; }

    public static <T> T retryAdmission(String key, Admission<T> admission, Sleeper sleeper) throws IOException {
        int attempt = 0;
        while (true) {
            try { return admission.send(key); }
            catch (IOException lost) {
                sleeper.sleep(backoffMs(attempt++));
            }
        }
    }

    private static long backoffMs(int attempt) {
        return Math.min(30000L, 500L << Math.min(attempt, 6));
    }

    public interface TokenStream<T> { T open(String token) throws IOException; }

    static final int MAX_TTS_OPENS = 3;

    /** A null stream denotes an expired token; renew the same sentence receipt, with backoff, a bounded number of times. */
    public static <T> T openTts(String key, Admission<String> admission, TokenStream<T> stream, Sleeper sleeper) throws IOException {
        for (int expired = 0; ; ) {
            String token = retryAdmission(key, admission, sleeper);
            if (token == null) return null;
            T opened = stream.open(token);
            if (opened != null) return opened;
            if (++expired >= MAX_TTS_OPENS) return null;
            sleeper.sleep(backoffMs(expired - 1));
        }
    }

    public static int selectSet(String[] ids, boolean[] defaults, String preferred) {
        int selected = -1;
        for (int i = 0; i < ids.length; i++) {
            if (ids[i].equals(preferred)) return i;
            if (selected < 0 || defaults[i]) selected = i;
        }
        return selected;
    }

    public static boolean refreshRejectedVersion(int status, String error) {
        return status == 409 && "version_conflict".equals(error);
    }

    public DurableVoiceProtocol(String generationId) {
        if (generationId == null || !generationId.matches("[A-Za-z0-9_-]+")) {
            throw new IllegalArgumentException("Invalid generation id");
        }
        this.generationId = generationId;
        this.threadId = null;
    }

    private DurableVoiceProtocol(String threadId, boolean threadMode) {
        if (threadId == null || !threadId.matches("[A-Za-z0-9_-]+")) {
            throw new IllegalArgumentException("Invalid thread id");
        }
        this.generationId = null;
        this.threadId = threadId;
        this.threadMode = true;
    }

    public static DurableVoiceProtocol forThread(String threadId) {
        return new DurableVoiceProtocol(threadId, true);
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
    public String threadEventsPath() { return "/threads/" + threadId + "/events?after_seq=" + seq; }
    public String approvalPath() { return "/threads/" + threadId + "/approvals/" + pendingRequestId; }

    private final StringBuilder pendingLine = new StringBuilder();

    public interface LineConsumer { void accept(String line) throws IOException; }

    public void feed(String chunk, LineConsumer consumer) throws IOException {
        pendingLine.append(chunk);
        int newline;
        while ((newline = pendingLine.indexOf("\n")) >= 0) {
            String line = pendingLine.substring(0, newline);
            pendingLine.delete(0, newline + 1);
            if (!line.trim().isEmpty()) consumer.accept(line);
        }
    }

    public void resetView() { pendingLine.setLength(0); }

    public boolean apply(long next, String type, String value) throws IOException {
        if ("heartbeat".equals(type) || next <= seq) return false;
        if (next != seq + 1) throw new IOException("Generation replay gap");
        seq = next;
        if ("error".equals(type)) throw new IOException("Generation failed");
        if ("delta".equals(type)) text.append(value);
        if ("saved".equals(type)) saved = true;
        return true;
    }

    public String eventsPath() { return threadMode ? threadEventsPath() : "/generations/" + generationId + "/events?after=" + seq; }
    public String stopPath() { return "/generations/" + generationId + "/stop"; }
    public String text() { return text.toString(); }
    public boolean saved() { return saved; }
}
