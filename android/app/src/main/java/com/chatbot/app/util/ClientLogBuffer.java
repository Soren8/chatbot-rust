package com.chatbot.app.util;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Bounded in-memory ring of recent client log lines, oldest first. */
public final class ClientLogBuffer {
    public static final class Entry {
        public final long timeMillis;
        public final String level;
        public final String message;

        Entry(long timeMillis, String level, String message) {
            this.timeMillis = timeMillis;
            this.level = level;
            this.message = message;
        }
    }

    private final Entry[] ring;
    private int start;
    private int size;

    public ClientLogBuffer(int capacity) {
        if (capacity <= 0) {
            throw new IllegalArgumentException("capacity must be positive");
        }
        ring = new Entry[capacity];
    }

    public synchronized void append(long timeMillis, String level, String message) {
        Entry entry = new Entry(timeMillis, level == null ? "" : level, message == null ? "" : message);
        if (size < ring.length) {
            ring[(start + size) % ring.length] = entry;
            size++;
        } else {
            ring[start] = entry;
            start = (start + 1) % ring.length;
        }
    }

    public synchronized List<Entry> snapshot() {
        List<Entry> lines = new ArrayList<>(size);
        for (int i = 0; i < size; i++) {
            lines.add(ring[(start + i) % ring.length]);
        }
        return lines;
    }

    public synchronized void clear() {
        Arrays.fill(ring, null);
        start = 0;
        size = 0;
    }
}
