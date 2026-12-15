package com.chatbot.app.util;

import java.util.List;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Request target and body for {@link ClientLogReporter}: the per-call
 * selected origin, the {@code /client_logs} endpoint, report and crash
 * bodies, and the JSON payload.
 *
 * <p>Pure Java (no Android imports); see {@code ClientLogPayloadTest}.
 */
public final class ClientLogPayload {
    public static final int MAX_LINES_PER_REPORT = 64;
    public static final int MAX_LINE_CHARS = 512;

    private ClientLogPayload() {
    }

    /** Normalized flavor resource, or null when it cannot be read. */
    public static String flavorUrl(Supplier<String> resource, Consumer<Throwable> onFailure) {
        try {
            return ServerUrlResolver.normalizeResource(resource.get());
        } catch (Throwable t) {
            onFailure.accept(t);
            return null;
        }
    }

    /**
     * Selected origin at call time: a valid persisted override, else the
     * flavor default. When the selection itself fails, the canonical flavor
     * origin (or null without one).
     */
    public static String origin(Supplier<ServerUrlSetting.Store> store, Supplier<String> flavorUrl,
            Consumer<Throwable> onFailure) {
        try {
            return ServerUrlSetting.selected(store.get(), flavorUrl.get());
        } catch (Throwable t) {
            onFailure.accept(t);
            String flavor = flavorUrl.get();
            return (flavor != null && !flavor.isEmpty())
                    ? ServerUrlResolver.resolveCanonical(flavor) : null;
        }
    }

    public static String endpoint(String origin) {
        return origin + "/client_logs";
    }

    public static String reportBody(String level, String message) {
        StringBuilder sb = new StringBuilder();
        appendLine(sb, level + ": " + message);
        return sb.toString();
    }

    /** Crash header, stack trace, then the most recent log history lines. */
    public static String crashBody(String threadName, String stackTrace, List<String> history) {
        StringBuilder sb = new StringBuilder();
        sb.append("CRASH: uncaught exception on thread ")
                .append(threadName != null ? threadName : "unknown")
                .append('\n');
        if (stackTrace != null) {
            sb.append(stackTrace);
        }
        int start = Math.max(0, history.size() - (MAX_LINES_PER_REPORT - 2));
        for (int i = start; i < history.size(); i++) {
            appendLine(sb, history.get(i));
        }
        return sb.toString();
    }

    public static String json(String body) {
        return "{\"source\":\"android\",\"lines\":[\"" + jsonEscape(body) + "\"]}";
    }

    private static void appendLine(StringBuilder sb, String line) {
        if (line == null) {
            return;
        }
        String trimmed = line.length() > MAX_LINE_CHARS ? line.substring(0, MAX_LINE_CHARS) : line;
        sb.append(trimmed.replace("\n", " | ")).append('\n');
    }

    private static String jsonEscape(String s) {
        StringBuilder out = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': out.append("\\\\"); break;
                case '"': out.append("\\\""); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
            }
        }
        return out.toString();
    }
}
