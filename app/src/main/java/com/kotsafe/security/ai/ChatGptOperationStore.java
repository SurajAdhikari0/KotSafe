package com.kotsafe.security.ai;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Persistent SQLite store for ChatGPT MCP operation lifecycle, transition history,
 * duplicate-command prevention, and process-restart recovery.
 */
public final class ChatGptOperationStore extends SQLiteOpenHelper {
    private static final String DB_NAME = "chatgpt_operations.db";
    private static final int DB_VERSION = 1;
    private static final String TABLE_OPS = "operations";
    private static final String TABLE_TRANSITIONS = "operation_transitions";
    private static volatile ChatGptOperationStore instance;

    private static final Set<String> TERMINAL_STATES = new HashSet<>(Arrays.asList(
            "SUCCEEDED", "FAILED", "REJECTED", "EXPIRED", "CANCELLED", "UNKNOWN"));

    public static final class OperationRecord {
        public final String operationId;
        public final String requestId;
        public final String deviceId;
        public final String action;
        public final String argumentsJson;
        public final String state;
        public final long createdAt;
        public final long updatedAt;
        public final long expiresAt;
        public final String errorCode;
        public final String diagnosticMessage;
        public final String resultJson;
        public final boolean syncedTerminal;

        OperationRecord(String operationId, String requestId, String deviceId, String action,
                        String argumentsJson, String state, long createdAt, long updatedAt,
                        long expiresAt, String errorCode, String diagnosticMessage,
                        String resultJson, boolean syncedTerminal) {
            this.operationId = operationId;
            this.requestId = requestId;
            this.deviceId = deviceId;
            this.action = action;
            this.argumentsJson = argumentsJson;
            this.state = state;
            this.createdAt = createdAt;
            this.updatedAt = updatedAt;
            this.expiresAt = expiresAt;
            this.errorCode = errorCode;
            this.diagnosticMessage = diagnosticMessage;
            this.resultJson = resultJson;
            this.syncedTerminal = syncedTerminal;
        }
    }

    public static final class TransitionRecord {
        public final String operationId;
        public final String requestId;
        public final String deviceId;
        public final String action;
        public final String previousState;
        public final String newState;
        public final long timestamp;
        public final long expiresAt;
        public final String errorCode;
        public final String diagnosticMessage;

        TransitionRecord(String operationId, String requestId, String deviceId, String action,
                         String previousState, String newState, long timestamp, long expiresAt,
                         String errorCode, String diagnosticMessage) {
            this.operationId = operationId;
            this.requestId = requestId;
            this.deviceId = deviceId;
            this.action = action;
            this.previousState = previousState;
            this.newState = newState;
            this.timestamp = timestamp;
            this.expiresAt = expiresAt;
            this.errorCode = errorCode;
            this.diagnosticMessage = diagnosticMessage;
        }
    }

    private ChatGptOperationStore(Context context) {
        super(context.getApplicationContext(), DB_NAME, null, DB_VERSION);
    }

    public static ChatGptOperationStore getInstance(Context context) {
        if (instance == null) {
            synchronized (ChatGptOperationStore.class) {
                if (instance == null) {
                    instance = new ChatGptOperationStore(context);
                }
            }
        }
        return instance;
    }

    static void resetInstanceForTests() {
        synchronized (ChatGptOperationStore.class) {
            if (instance != null) {
                instance.close();
                instance = null;
            }
        }
    }

    public static boolean isTerminalState(String state) {
        return state != null && TERMINAL_STATES.contains(state);
    }

    public static String sanitizeDiagnostic(String message) {
        if (message == null) return null;
        StringBuilder sb = new StringBuilder(Math.min(message.length(), 240));
        boolean lastSpace = false;
        for (int i = 0; i < message.length() && sb.length() < 240; i++) {
            char c = message.charAt(i);
            if (c < ' ' || c == 0x7f) {
                if (!lastSpace && sb.length() > 0) {
                    sb.append(' ');
                    lastSpace = true;
                }
            } else if (Character.isWhitespace(c)) {
                if (!lastSpace && sb.length() > 0) {
                    sb.append(' ');
                    lastSpace = true;
                }
            } else {
                sb.append(c);
                lastSpace = false;
            }
        }
        String cleaned = sb.toString().trim();
        return cleaned.isEmpty() ? null : cleaned;
    }

    @Override
    public void onConfigure(SQLiteDatabase db) {
        super.onConfigure(db);
        db.enableWriteAheadLogging();
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE IF NOT EXISTS " + TABLE_OPS + " ("
                + "operation_id TEXT PRIMARY KEY, "
                + "request_id TEXT NOT NULL, "
                + "device_id TEXT NOT NULL, "
                + "action TEXT NOT NULL, "
                + "arguments_json TEXT NOT NULL, "
                + "state TEXT NOT NULL, "
                + "created_at INTEGER NOT NULL, "
                + "updated_at INTEGER NOT NULL, "
                + "expires_at INTEGER NOT NULL, "
                + "error_code TEXT, "
                + "diagnostic_message TEXT, "
                + "result_json TEXT, "
                + "synced_terminal INTEGER NOT NULL DEFAULT 0)");
        db.execSQL("CREATE TABLE IF NOT EXISTS " + TABLE_TRANSITIONS + " ("
                + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                + "operation_id TEXT NOT NULL, "
                + "request_id TEXT NOT NULL, "
                + "device_id TEXT NOT NULL, "
                + "action TEXT NOT NULL, "
                + "previous_state TEXT, "
                + "new_state TEXT NOT NULL, "
                + "timestamp INTEGER NOT NULL, "
                + "expires_at INTEGER NOT NULL, "
                + "error_code TEXT, "
                + "diagnostic_message TEXT)");
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_ops_sync ON " + TABLE_OPS + "(synced_terminal, state)");
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_op_trans ON " + TABLE_TRANSITIONS + "(operation_id, id)");
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        db.execSQL("DROP TABLE IF EXISTS " + TABLE_TRANSITIONS);
        db.execSQL("DROP TABLE IF EXISTS " + TABLE_OPS);
        onCreate(db);
    }

    public synchronized boolean admitDelivered(String operationId, String requestId, String deviceId,
                                               String action, String argumentsJson, long expiresAt,
                                               long nowEpochSec) {
        if (getOperationLocked(operationId) != null) {
            return false;
        }
        String req = (requestId == null || requestId.isEmpty()) ? operationId : requestId;
        String args = argumentsJson == null ? "{}" : argumentsJson;
        String diag = "Delivered to KotSafe device agent";
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            ContentValues cv = new ContentValues();
            cv.put("operation_id", operationId);
            cv.put("request_id", req);
            cv.put("device_id", deviceId);
            cv.put("action", action);
            cv.put("arguments_json", args);
            cv.put("state", "DELIVERED");
            cv.put("created_at", nowEpochSec);
            cv.put("updated_at", nowEpochSec);
            cv.put("expires_at", expiresAt);
            cv.put("diagnostic_message", diag);
            cv.put("synced_terminal", 0);
            db.insertOrThrow(TABLE_OPS, null, cv);

            insertTransitionLocked(db, operationId, req, deviceId, action, null, "DELIVERED",
                    nowEpochSec, expiresAt, null, diag);
            db.setTransactionSuccessful();
            return true;
        } finally {
            db.endTransaction();
        }
    }

    public synchronized boolean recordTransition(String operationId, String newState,
                                                   String errorCode, String diagnosticMessage,
                                                   String resultJson, long nowEpochSec) {
        OperationRecord current = getOperationLocked(operationId);
        if (current == null || isTerminalState(current.state)) {
            return false;
        }
        if (current.state.equals(newState) && resultJson == null) {
            return true;
        }
        String cleanDiag = sanitizeDiagnostic(diagnosticMessage);
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            ContentValues cv = new ContentValues();
            cv.put("state", newState);
            cv.put("updated_at", nowEpochSec);
            cv.put("error_code", errorCode);
            cv.put("diagnostic_message", cleanDiag);
            if (resultJson != null) {
                cv.put("result_json", resultJson);
            }
            if (isTerminalState(newState)) {
                cv.put("synced_terminal", 0);
            }
            db.update(TABLE_OPS, cv, "operation_id = ?", new String[]{operationId});
            insertTransitionLocked(db, operationId, current.requestId, current.deviceId,
                    current.action, current.state, newState, nowEpochSec, current.expiresAt,
                    errorCode, cleanDiag);
            db.setTransactionSuccessful();
            return true;
        } finally {
            db.endTransaction();
        }
    }

    public synchronized void markTerminalSynced(String operationId) {
        SQLiteDatabase db = getWritableDatabase();
        ContentValues cv = new ContentValues();
        cv.put("synced_terminal", 1);
        db.update(TABLE_OPS, cv, "operation_id = ?", new String[]{operationId});
    }

    public synchronized List<OperationRecord> recoverAndCollectPending(String deviceId, long nowEpochSec) {
        SQLiteDatabase db = getWritableDatabase();
        List<OperationRecord> needSync = new ArrayList<>();
        db.beginTransaction();
        try {
            try (Cursor c = db.query(TABLE_OPS, null, "device_id = ?", new String[]{deviceId}, null, null, "created_at ASC")) {
                while (c.moveToNext()) {
                    OperationRecord rec = fromCursor(c);
                    if (!isTerminalState(rec.state)) {
                        String nextState = ("AWAITING_APPROVAL".equals(rec.state) && rec.expiresAt <= nowEpochSec)
                                ? "EXPIRED" : "UNKNOWN";
                        String code = "EXPIRED".equals(nextState)
                                ? "APPROVAL_TIMED_OUT" : "PROCESS_RESTARTED_INTERRUPTED";
                        String diag = "EXPIRED".equals(nextState)
                                ? "Local approval timed out while KotSafe was unavailable"
                                : "KotSafe restarted before operation completion could be verified";
                        String fallbackResult = "{\"reason\":\"" + diag + "\",\"error_code\":\"" + code + "\"}";
                        ContentValues cv = new ContentValues();
                        cv.put("state", nextState);
                        cv.put("updated_at", nowEpochSec);
                        cv.put("error_code", code);
                        cv.put("diagnostic_message", diag);
                        cv.put("result_json", fallbackResult);
                        cv.put("synced_terminal", rec.expiresAt > nowEpochSec ? 0 : 1);
                        db.update(TABLE_OPS, cv, "operation_id = ?", new String[]{rec.operationId});
                        insertTransitionLocked(db, rec.operationId, rec.requestId, rec.deviceId,
                                rec.action, rec.state, nextState, nowEpochSec, rec.expiresAt, code, diag);
                        if (rec.expiresAt > nowEpochSec) {
                            needSync.add(new OperationRecord(rec.operationId, rec.requestId, rec.deviceId,
                                    rec.action, rec.argumentsJson, nextState, rec.createdAt, nowEpochSec,
                                    rec.expiresAt, code, diag, fallbackResult, false));
                        }
                    } else if (!rec.syncedTerminal && rec.expiresAt > nowEpochSec) {
                        needSync.add(rec);
                    }
                }
            }
            db.delete(TABLE_TRANSITIONS, "timestamp < ?", new String[]{String.valueOf(nowEpochSec - 7 * 86400L)});
            db.delete(TABLE_OPS, "expires_at < ?", new String[]{String.valueOf(nowEpochSec - 7 * 86400L)});
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
        return needSync;
    }

    public synchronized OperationRecord getOperation(String operationId) {
        return getOperationLocked(operationId);
    }

    public synchronized List<TransitionRecord> getTransitions(String operationId) {
        List<TransitionRecord> out = new ArrayList<>();
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.query(TABLE_TRANSITIONS, null, "operation_id = ?", new String[]{operationId}, null, null, "id ASC")) {
            while (c.moveToNext()) {
                out.add(new TransitionRecord(
                        c.getString(c.getColumnIndexOrThrow("operation_id")),
                        c.getString(c.getColumnIndexOrThrow("request_id")),
                        c.getString(c.getColumnIndexOrThrow("device_id")),
                        c.getString(c.getColumnIndexOrThrow("action")),
                        c.getString(c.getColumnIndexOrThrow("previous_state")),
                        c.getString(c.getColumnIndexOrThrow("new_state")),
                        c.getLong(c.getColumnIndexOrThrow("timestamp")),
                        c.getLong(c.getColumnIndexOrThrow("expires_at")),
                        c.getString(c.getColumnIndexOrThrow("error_code")),
                        c.getString(c.getColumnIndexOrThrow("diagnostic_message"))));
            }
        }
        return out;
    }

    private OperationRecord getOperationLocked(String operationId) {
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.query(TABLE_OPS, null, "operation_id = ?", new String[]{operationId}, null, null, null)) {
            if (c.moveToFirst()) {
                return fromCursor(c);
            }
        }
        return null;
    }

    private static void insertTransitionLocked(SQLiteDatabase db, String operationId, String requestId,
                                               String deviceId, String action, String previousState,
                                               String newState, long timestamp, long expiresAt,
                                               String errorCode, String diagnosticMessage) {
        ContentValues t = new ContentValues();
        t.put("operation_id", operationId);
        t.put("request_id", requestId);
        t.put("device_id", deviceId);
        t.put("action", action);
        if (previousState != null) {
            t.put("previous_state", previousState);
        } else {
            t.putNull("previous_state");
        }
        t.put("new_state", newState);
        t.put("timestamp", timestamp);
        t.put("expires_at", expiresAt);
        t.put("error_code", errorCode);
        t.put("diagnostic_message", diagnosticMessage);
        db.insertOrThrow(TABLE_TRANSITIONS, null, t);
    }

    private static OperationRecord fromCursor(Cursor c) {
        return new OperationRecord(
                c.getString(c.getColumnIndexOrThrow("operation_id")),
                c.getString(c.getColumnIndexOrThrow("request_id")),
                c.getString(c.getColumnIndexOrThrow("device_id")),
                c.getString(c.getColumnIndexOrThrow("action")),
                c.getString(c.getColumnIndexOrThrow("arguments_json")),
                c.getString(c.getColumnIndexOrThrow("state")),
                c.getLong(c.getColumnIndexOrThrow("created_at")),
                c.getLong(c.getColumnIndexOrThrow("updated_at")),
                c.getLong(c.getColumnIndexOrThrow("expires_at")),
                c.getString(c.getColumnIndexOrThrow("error_code")),
                c.getString(c.getColumnIndexOrThrow("diagnostic_message")),
                c.getString(c.getColumnIndexOrThrow("result_json")),
                c.getInt(c.getColumnIndexOrThrow("synced_terminal")) != 0);
    }
}
