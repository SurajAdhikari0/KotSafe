package com.kotsafe.security.model;

import java.util.*;

/** Time-limited observation window. No frequency or repetition grants trust. */
final class AdaptiveFingerprintEngine {
    private static final long WINDOW = 24L * 3600000;
    private final Map<String, Window> windows = new LinkedHashMap<String, Window>(128, .75f, true) {
        protected boolean removeEldestEntry(Map.Entry<String, Window> e) { return size() > 512; }
    };
    private static final class Window {
        long start;
        int samples;
        final Set<String> seen = new HashSet<>();
    }
    static boolean valid(String value) {
        return value != null && value.matches("[tq][a-z0-9]{2}[di][0-9]{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}");
    }
    synchronized boolean drift(String key, String value, long now, boolean atypical) {
        if (key == null || !valid(value)) return false;
        Window w = windows.get(key);
        if (w == null || now < w.start || now - w.start >= WINDOW) {
            w = new Window();
            w.start = now;
            windows.put(key, w);
        }
        if (atypical) return !w.seen.contains(value);
        if (w.samples < 5) {
            w.samples++;
            w.seen.add(value);
            return false;
        }
        return !w.seen.contains(value);
    }
}
