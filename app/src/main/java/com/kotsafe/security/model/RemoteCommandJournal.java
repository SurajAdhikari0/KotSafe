package com.kotsafe.security.model;

import android.content.SharedPreferences;

/** Durable at-most-once command admission. Interrupted commands are not replayed. */
final class RemoteCommandJournal {
    private final SharedPreferences prefs;
    private static final Object LOCK = new Object();
    private static final long RETENTION_MS = 24 * 60 * 60 * 1000L;
    RemoteCommandJournal(SharedPreferences prefs) { this.prefs = prefs; }

    String claim(String path, long now) {
        synchronized (LOCK) {
        String existing = prefs.getString(path, null);
        if (existing != null) return existing.substring(existing.indexOf(':') + 1);
        SharedPreferences.Editor edit = prefs.edit();
        int retained = 0;
        for (java.util.Map.Entry<String, ?> item : prefs.getAll().entrySet()) {
            try {
                String record = (String) item.getValue();
                long time = Long.parseLong(record.substring(0, record.indexOf(':')));
                if (now >= time && now - time > RETENTION_MS) edit.remove(item.getKey());
                else retained++;
            } catch (RuntimeException invalid) { edit.remove(item.getKey()); }
        }
        if (retained >= 512) throw new IllegalStateException("Command journal capacity reached");
        if (!edit.putString(path, now + ":CLAIMED").commit())
            throw new IllegalStateException("Cannot persist command admission");
        return null;
        }
    }

    void finish(String path, String status, long now) {
        synchronized (LOCK) {
        if (!prefs.edit().putString(path, now + ":" + status).commit())
            throw new IllegalStateException("Cannot persist command result");
        }
    }
}
