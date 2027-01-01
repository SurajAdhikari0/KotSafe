/*
 * This file is part of KotSafe.
 * GPL-3.0 License — see <http://www.gnu.org/licenses/>
 */

package com.kotsafe.security.model;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import java.util.ArrayList;
import java.util.List;

/**
 * SQLite storage for scan execution history, background reports, and security audit telemetry.
 */
public class ScanReportDbHelper extends SQLiteOpenHelper {
    private static final String DATABASE_NAME = "scan_reports.db";
    private static final int DATABASE_VERSION = 5;

    public static final String TABLE_REPORTS = "scan_reports";

    public static final String COL_ID = "id";
    public static final String COL_TIMESTAMP = "timestamp";
    public static final String COL_SCAN_MODE = "scan_mode";
    public static final String COL_IS_BACKGROUND = "is_background";
    public static final String COL_SECURITY_SCORE = "security_score";
    public static final String COL_THREATS_DETECTED = "threats_detected";
    public static final String COL_SUSPICIOUS_DETECTED = "suspicious_detected";
    public static final String COL_LOW_RISK_COUNT = "low_risk_count";
    public static final String COL_PACKAGES_SCANNED = "packages_scanned";
    public static final String COL_SPLITS_SCANNED = "splits_scanned";
    public static final String COL_STORAGE_SCANNED = "storage_scanned";
    public static final String COL_IPS_SCANNED = "ips_scanned";
    public static final String COL_URLS_SCANNED = "urls_scanned";
    public static final String COL_DURATION_MS = "duration_ms";
    public static final String COL_SUMMARY = "summary";

    private static ScanReportDbHelper sInstance;

    public static synchronized ScanReportDbHelper getInstance(Context context) {
        if (sInstance == null) {
            sInstance = new ScanReportDbHelper(context.getApplicationContext());
        }
        return sInstance;
    }

    private ScanReportDbHelper(Context context) {
        super(context, DATABASE_NAME, null, DATABASE_VERSION);
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        String createSql = "CREATE TABLE " + TABLE_REPORTS + " (" +
                COL_ID + " INTEGER PRIMARY KEY AUTOINCREMENT, " +
                COL_TIMESTAMP + " INTEGER NOT NULL, " +
                COL_SCAN_MODE + " TEXT NOT NULL, " +
                COL_IS_BACKGROUND + " INTEGER NOT NULL DEFAULT 0, " +
                COL_SECURITY_SCORE + " INTEGER NOT NULL DEFAULT 100, " +
                COL_THREATS_DETECTED + " INTEGER NOT NULL DEFAULT 0, " +
                COL_SUSPICIOUS_DETECTED + " INTEGER NOT NULL DEFAULT 0, " +
                COL_LOW_RISK_COUNT + " INTEGER NOT NULL DEFAULT 0, " +
                COL_PACKAGES_SCANNED + " INTEGER NOT NULL DEFAULT 0, " +
                COL_SPLITS_SCANNED + " INTEGER NOT NULL DEFAULT 0, " +
                COL_STORAGE_SCANNED + " INTEGER NOT NULL DEFAULT 0, " +
                COL_IPS_SCANNED + " INTEGER NOT NULL DEFAULT 0, " +
                COL_URLS_SCANNED + " INTEGER NOT NULL DEFAULT 0, " +
                COL_DURATION_MS + " INTEGER NOT NULL DEFAULT 0, " +
                COL_SUMMARY + " TEXT" +
                ");";
        db.execSQL(createSql);
        addSnapshotColumns(db);
        addCoverageColumns(db);
        addJobAndCorrelationColumns(db);
        ScanJobRepository.migrate(db);
        db.execSQL("CREATE INDEX idx_report_time ON " + TABLE_REPORTS + " (" + COL_TIMESTAMP + " DESC);");
        db.execSQL("CREATE INDEX idx_report_bg ON " + TABLE_REPORTS + " (" + COL_IS_BACKGROUND + ");");
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        if (oldVersion < 2) addSnapshotColumns(db);
        if (oldVersion < 3) addCoverageColumns(db);
        if (oldVersion < 4) addJobAndCorrelationColumns(db);
        if (oldVersion < 5) ScanJobRepository.migrate(db);
    }

    private static void addJobAndCorrelationColumns(SQLiteDatabase db) {
        db.execSQL("ALTER TABLE scan_reports ADD COLUMN scan_job_id TEXT");
        db.execSQL("ALTER TABLE scan_reports ADD COLUMN origin_operation_id TEXT");
        db.execSQL("CREATE TABLE IF NOT EXISTS scan_jobs (" +
                "job_id TEXT PRIMARY KEY, " +
                "origin_operation_id TEXT, " +
                "request_id TEXT, " +
                "scan_mode TEXT NOT NULL, " +
                "job_state TEXT NOT NULL, " +
                "processing_stage TEXT, " +
                "total_items INTEGER NOT NULL DEFAULT 0, " +
                "scanned_items INTEGER NOT NULL DEFAULT 0, " +
                "progress_percent INTEGER NOT NULL DEFAULT 0, " +
                "heartbeat_utc INTEGER NOT NULL DEFAULT 0, " +
                "eta_seconds INTEGER NOT NULL DEFAULT -1, " +
                "error_code TEXT, " +
                "error_detail TEXT, " +
                "report_id TEXT, " +
                "created_at INTEGER NOT NULL DEFAULT 0, " +
                "started_at INTEGER NOT NULL DEFAULT 0, " +
                "completed_at INTEGER NOT NULL DEFAULT 0)");
    }

    private static void addCoverageColumns(SQLiteDatabase db) {
        db.execSQL("ALTER TABLE scan_reports ADD COLUMN package_snapshot TEXT");
        db.execSQL("ALTER TABLE scan_reports ADD COLUMN coverage_notes TEXT");
    }

    private static void addSnapshotColumns(SQLiteDatabase db) {
        db.execSQL("ALTER TABLE scan_reports ADD COLUMN run_id TEXT");
        db.execSQL("ALTER TABLE scan_reports ADD COLUMN signature_version INTEGER");
        db.execSQL("ALTER TABLE scan_reports ADD COLUMN model_version INTEGER");
        db.execSQL("ALTER TABLE scan_reports ADD COLUMN finding_snapshot TEXT");
        db.execSQL("UPDATE scan_reports SET run_id='legacy-' || id WHERE run_id IS NULL");
        db.execSQL("CREATE UNIQUE INDEX idx_scan_run ON scan_reports(run_id)");
        db.execSQL("CREATE TABLE scan_attempts(run_id TEXT PRIMARY KEY, started INTEGER NOT NULL, state TEXT NOT NULL)");
    }

    // Tracking must never block a protection run when history is unavailable.
    public static String beginAttempt(Context context, String remoteRequest) {
        String run = remoteRequest == null || remoteRequest.trim().isEmpty()
                ? java.util.UUID.randomUUID().toString() : "remote-" + AppIntegrityEngine.digest(remoteRequest);
        try {
            SQLiteDatabase db = getInstance(context).getWritableDatabase();
            db.execSQL("INSERT OR IGNORE INTO scan_attempts(run_id,started,state) VALUES(?,?,'Unfinished')",
                    new Object[]{run,System.currentTimeMillis()});
            db.execSQL("DELETE FROM scan_attempts WHERE rowid NOT IN (SELECT rowid FROM scan_attempts ORDER BY rowid DESC LIMIT 64)");
        } catch (RuntimeException unavailable) {
            android.util.Log.w("ScanHistory","Could not record scan start");
        }
        return run;
    }

    public static void failedAttempt(Context context, String run) {
        if (run == null) return;
        try {
            getInstance(context).getWritableDatabase().execSQL(
                    "UPDATE scan_attempts SET state='Failed' WHERE run_id=?",new Object[]{run});
        } catch (RuntimeException unavailable) {
            android.util.Log.w("ScanHistory","Could not record scan failure");
        }
    }

    public String latestIncomplete() {
        try (Cursor c = getReadableDatabase().rawQuery(
                "SELECT a.started,a.state FROM scan_attempts a LEFT JOIN scan_reports r ON a.run_id=r.run_id "
                + "WHERE r.id IS NULL ORDER BY a.started DESC,a.rowid DESC LIMIT 1",null)) {
            if (!c.moveToFirst()) return null;
            return c.getString(1) + " · " + new java.util.Date(c.getLong(0));
        }
    }

    public synchronized long insertReport(ScanReportEntry entry) {
        SQLiteDatabase db = getWritableDatabase();
        ContentValues values = new ContentValues();
        if (entry.runId == null || entry.runId.isEmpty()) throw new IllegalArgumentException("Missing scan ID");
        values.put("run_id", entry.runId);
        values.put("scan_job_id", entry.scanJobId);
        values.put("origin_operation_id", entry.originOperationId);
        values.put("origin_type", entry.originType);
        values.put("assessment_json", entry.assessmentJson);
        values.put("findings_json", entry.findingsJson);
        values.put("signature_version", entry.signatureVersion);
        values.put("model_version", entry.modelVersion);
        values.put("finding_snapshot", entry.findingSnapshot);
        values.put("package_snapshot",entry.packageSnapshot);
        values.put("coverage_notes",entry.coverageNotes);
        values.put(COL_TIMESTAMP, entry.timestamp);
        values.put(COL_SCAN_MODE, entry.scanMode);
        values.put(COL_IS_BACKGROUND, entry.isBackground ? 1 : 0);
        values.put(COL_SECURITY_SCORE, entry.securityScore);
        values.put(COL_THREATS_DETECTED, entry.threatsDetected);
        values.put(COL_SUSPICIOUS_DETECTED, entry.suspiciousDetected);
        values.put(COL_LOW_RISK_COUNT, entry.lowRiskCount);
        values.put(COL_PACKAGES_SCANNED, entry.packagesScanned);
        values.put(COL_SPLITS_SCANNED, entry.splitsScanned);
        values.put(COL_STORAGE_SCANNED, entry.storageScanned);
        values.put(COL_IPS_SCANNED, entry.ipsScanned);
        values.put(COL_URLS_SCANNED, entry.urlsScanned);
        values.put(COL_DURATION_MS, entry.durationMs);
        values.put(COL_SUMMARY, entry.summary);

        db.beginTransaction();
        try {
            long storedId = insertOnce(db, entry.runId, values);
            db.delete("scan_attempts","run_id=?",new String[]{entry.runId});
            db.setTransactionSuccessful();
            entry.id = storedId;
            return storedId;
        } finally {
            db.endTransaction();
        }
    }

    private long insertOnce(SQLiteDatabase db, String runId, ContentValues values) {
        try {
            return db.insertOrThrow(TABLE_REPORTS, null, values);
        } catch (android.database.sqlite.SQLiteConstraintException conflict) {
            // Only a retried run may reuse an existing immutable row.
            try (Cursor c = db.query(TABLE_REPORTS, new String[]{COL_ID}, "run_id=?",
                    new String[]{runId}, null, null, null)) {
                if (!c.moveToFirst()) throw conflict;
                return c.getLong(0);
            }
        }
    }

    public synchronized boolean updateReport(ScanReportEntry entry) {
        if (entry == null || entry.id <= 0) return false;
        SQLiteDatabase db = getWritableDatabase();
        ContentValues values = new ContentValues();
        values.put(COL_SECURITY_SCORE, entry.securityScore);
        values.put(COL_THREATS_DETECTED, entry.threatsDetected);
        values.put(COL_SUSPICIOUS_DETECTED, entry.suspiciousDetected);
        int rows = db.update(TABLE_REPORTS, values, COL_ID + " = ?", new String[]{String.valueOf(entry.id)});
        return rows > 0;
    }

    public synchronized ScanReportEntry getReportForJob(String jobId) {
        try (Cursor c = getReadableDatabase().query(TABLE_REPORTS, null, "scan_job_id=?",
                new String[]{jobId}, null, null, null, "1")) {
            return c.moveToFirst() ? cursorToEntry(c) : null;
        }
    }

    public synchronized List<ScanReportEntry> history(int limit, int offset) {
        if (limit < 1 || limit > 20 || offset < 0 || offset > 100000) throw new IllegalArgumentException("Invalid page");
        List<ScanReportEntry> rows = new ArrayList<>();
        try (Cursor c = getReadableDatabase().query(TABLE_REPORTS, null, null, null, null, null,
                "timestamp DESC,id DESC", offset + "," + limit)) {
            while (c.moveToNext()) rows.add(cursorToEntry(c));
        }
        return rows;
    }

    public synchronized List<ScanReportEntry> historyForBinding(int limit,int offset,String binding,boolean completedOnly) {
        if(limit<1||limit>20||offset<0||offset>100000)throw new IllegalArgumentException("Invalid page");
        String where="(r.scan_job_id IS NULL OR j.origin_type<>'MCP' OR j.device_binding=?)";
        if(completedOnly)where+=" AND (r.scan_job_id IS NULL OR j.job_state='COMPLETED')";
        List<ScanReportEntry> rows=new ArrayList<>();
        try(Cursor c=getReadableDatabase().rawQuery("SELECT r.* FROM scan_reports r LEFT JOIN scan_jobs j ON r.scan_job_id=j.job_id WHERE "+where+" ORDER BY r.timestamp DESC,r.id DESC LIMIT ? OFFSET ?",
                new String[]{binding==null?"":binding,String.valueOf(limit),String.valueOf(offset)})){
            while(c.moveToNext())rows.add(cursorToEntry(c));
        }
        return rows;
    }

    public synchronized ScanReportEntry getLatestValidAssessment() {
        try (Cursor c = getReadableDatabase().query(TABLE_REPORTS, null, null, null, null, null,
                "timestamp DESC,id DESC")) {
            while (c.moveToNext()) {
                ScanReportEntry row = cursorToEntry(c);
                if (row.hasCoverage() && !AssessmentPolicy.isPartial(row)) return row;
            }
        }
        return null;
    }

    public synchronized ScanReportEntry getLatestReport() {
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.query(TABLE_REPORTS, null, null, null, null, null, COL_TIMESTAMP + " DESC, " + COL_ID + " DESC", "1")) {
            if (c != null && c.moveToFirst()) {
                return cursorToEntry(c);
            }
        }
        return null;
    }

    public synchronized ScanReportEntry getLatestBackgroundReport() {
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.query(TABLE_REPORTS, null, COL_IS_BACKGROUND + " = 1", null, null, null, COL_TIMESTAMP + " DESC, " + COL_ID + " DESC", "1")) {
            if (c != null && c.moveToFirst()) {
                return cursorToEntry(c);
            }
        }
        return null;
    }

    public synchronized List<ScanReportEntry> getAllReports(int limit) {
        List<ScanReportEntry> list = new ArrayList<>();
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.query(TABLE_REPORTS, null, null, null, null, null, COL_TIMESTAMP + " DESC, " + COL_ID + " DESC", String.valueOf(limit))) {
            while (c != null && c.moveToNext()) {
                list.add(cursorToEntry(c));
            }
        }
        return list;
    }

    public synchronized int clearReportsOlderThan(int days) {
        long cutoff = System.currentTimeMillis() - ((long) days * 24L * 60L * 60L * 1000L);
        SQLiteDatabase db = getWritableDatabase();
        return db.delete(TABLE_REPORTS, COL_TIMESTAMP + " < ?", new String[]{String.valueOf(cutoff)});
    }

    private ScanReportEntry cursorToEntry(Cursor c) {
        ScanReportEntry e = new ScanReportEntry();
        e.runId = c.getString(c.getColumnIndexOrThrow("run_id"));
        e.scanJobId = c.getString(c.getColumnIndexOrThrow("scan_job_id"));
        e.originOperationId = c.getString(c.getColumnIndexOrThrow("origin_operation_id"));
        e.originType = c.getString(c.getColumnIndexOrThrow("origin_type"));
        e.assessmentJson = c.getString(c.getColumnIndexOrThrow("assessment_json"));
        e.findingsJson = c.getString(c.getColumnIndexOrThrow("findings_json"));
        e.signatureVersion = c.getInt(c.getColumnIndexOrThrow("signature_version"));
        e.modelVersion = c.getInt(c.getColumnIndexOrThrow("model_version"));
        e.packageSnapshot = c.getString(c.getColumnIndexOrThrow("package_snapshot"));
        e.coverageNotes = c.getString(c.getColumnIndexOrThrow("coverage_notes"));
        e.findingSnapshot = c.getString(c.getColumnIndexOrThrow("finding_snapshot"));
        e.id = c.getLong(c.getColumnIndexOrThrow(COL_ID));
        e.timestamp = c.getLong(c.getColumnIndexOrThrow(COL_TIMESTAMP));
        e.scanMode = c.getString(c.getColumnIndexOrThrow(COL_SCAN_MODE));
        e.isBackground = c.getInt(c.getColumnIndexOrThrow(COL_IS_BACKGROUND)) == 1;
        e.securityScore = c.getInt(c.getColumnIndexOrThrow(COL_SECURITY_SCORE));
        e.threatsDetected = c.getInt(c.getColumnIndexOrThrow(COL_THREATS_DETECTED));
        e.suspiciousDetected = c.getInt(c.getColumnIndexOrThrow(COL_SUSPICIOUS_DETECTED));
        e.lowRiskCount = c.getInt(c.getColumnIndexOrThrow(COL_LOW_RISK_COUNT));
        e.packagesScanned = c.getInt(c.getColumnIndexOrThrow(COL_PACKAGES_SCANNED));
        e.splitsScanned = c.getInt(c.getColumnIndexOrThrow(COL_SPLITS_SCANNED));
        e.storageScanned = c.getInt(c.getColumnIndexOrThrow(COL_STORAGE_SCANNED));
        e.ipsScanned = c.getInt(c.getColumnIndexOrThrow(COL_IPS_SCANNED));
        e.urlsScanned = c.getInt(c.getColumnIndexOrThrow(COL_URLS_SCANNED));
        e.durationMs = c.getLong(c.getColumnIndexOrThrow(COL_DURATION_MS));
        e.summary = c.getString(c.getColumnIndexOrThrow(COL_SUMMARY));
        return e;
    }
}
