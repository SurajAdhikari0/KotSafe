package com.kotsafe.security.model;

import android.app.Application;
import android.content.Context;
import androidx.test.core.app.ApplicationProvider;
import com.kotsafe.security.ai.TlsInvestigation;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(application = Application.class, sdk = 34, manifest = Config.NONE)
public class SocUpgradeTest {
    @org.junit.Before @org.junit.After public void resetTestStores() throws Exception {
        // Robolectric can reuse process singletons across test applications.
        for (Class<?> type : new Class<?>[]{ScanReportDbHelper.class, UnifiedIncidentTimeline.class, AlertStore.class, MercenarySpywareDetector.class}) {
            java.lang.reflect.Field instance = type.getDeclaredField("sInstance");
            instance.setAccessible(true);
            Object value = instance.get(null);
            if (value instanceof MercenarySpywareDetector) {
                java.lang.reflect.Field worker = type.getDeclaredField("mScheduler");
                worker.setAccessible(true);
                ((java.util.concurrent.ScheduledExecutorService) worker.get(value)).shutdownNow();
            }
            if (value instanceof UnifiedIncidentTimeline) {
                java.lang.reflect.Field db = type.getDeclaredField("mDb");
                db.setAccessible(true);
                value = db.get(value);
            }
            if (value instanceof android.database.sqlite.SQLiteOpenHelper)
                ((android.database.sqlite.SQLiteOpenHelper) value).close();
            instance.set(null, null);
        }
    }
    @Test public void lastFiveAreStableWithoutDeletingOlderEvidence() {
        Context ctx = ApplicationProvider.getApplicationContext();
        ScanReportDbHelper db = ScanReportDbHelper.getInstance(ctx);
        for (int i = 1; i <= 7; i++) {
            ScanReportEntry entry = new ScanReportEntry();
            entry.timestamp = 123456;
            entry.packagesScanned = i;
            entry.isBackground = i % 2 == 0;
            assertTrue(db.insertReport(entry) > 0);
        }
        assertEquals(7, db.getAllReports(10).size());
        assertEquals(5, db.getAllReports(5).size());
        assertEquals(7, db.getLatestReport().packagesScanned);
        assertEquals(6, db.getLatestBackgroundReport().packagesScanned);
        assertEquals(3, db.getAllReports(5).get(4).packagesScanned);
    }

    @Test public void driftIsAdvisoryAndFeedbackPreservesEvidence() throws Exception {
        Context ctx = ApplicationProvider.getApplicationContext();
        MercenarySpywareDetector sensor = MercenarySpywareDetector.getInstance(ctx);
        for (int i = 0; i < 6; i++)
            sensor.inspectNetworkFlow(14567, "192.0.2.1",443,"linkedin.example",200,50,7.8f,
                    "t13i040200_1234567890ab_abcdef123456");
        UnifiedIncidentTimeline db = UnifiedIncidentTimeline.getInstance(ctx);
        assertEquals(1, db.tlsHistory(200).size());
        UnifiedIncidentTimeline.IncidentEvent event = db.tlsHistory(1).get(0);
        assertEquals(UnifiedIncidentTimeline.Severity.LOW,event.severity);
        assertEquals(event.id,db.tlsHistory(1).get(0).id);
        JSONObject args = new JSONObject().put("incident_id",event.correlationId);
        JSONObject assessment = TlsInvestigation.run(ctx,"investigate_security_finding",args);
        assertEquals("unknown",assessment.getString("verdict"));
        assertFalse(assessment.getBoolean("containment"));
        assertTrue(assessment.has("missing"));
        TlsInvestigation.run(ctx,"submit_false_positive_feedback",args);
        assertEquals(2,db.tlsHistory(200).size());
        assertEquals(1,TlsInvestigation.run(ctx,"get_false_positive_statistics",new JSONObject())
                .getInt("suspected_false_positives"));
        assertEquals("unknown",TlsInvestigation.run(ctx,"reanalyze_security_finding",args).getString("verdict"));
    }

    @Test public void missingOrChangedContextsNeverBecomeTrusted() {
        AdaptiveFingerprintEngine engine = new AdaptiveFingerprintEngine();
        String a = "t13d1516h2_8daaf6152771_e5627efa2ab1";
        String b = "t13d1416h2_8daaf6152771_e5627efa2ab1";
        assertFalse(AdaptiveFingerprintEngine.valid(""));
        assertFalse(AdaptiveFingerprintEngine.valid("incomplete"));
        for(int i=0;i<5;i++) assertFalse(engine.drift("original",a,i,false));
        assertTrue(engine.drift("original",b,6,false));
        for(String key : new String[]{"google-update","microsoft-update","signer-rotation","wifi","mobile","vpn"})
            assertFalse(engine.drift(key,b,7,false));
        for(int i=0;i<100;i++) assertTrue(engine.drift("original",b,10+i,true));
        assertFalse(engine.drift("original",b,86400000L,false));
    }

    @Test public void muteIsScopedAuditedAndRevocable() throws Exception {
        Context ctx = ApplicationProvider.getApplicationContext();
        UnifiedIncidentTimeline timeline = UnifiedIncidentTimeline.getInstance(ctx);
        String id = AppIntegrityEngine.digest("scoped");
        timeline.record(new UnifiedIncidentTimeline.IncidentEvent.Builder()
                .title("JA4_TLS_STACK_DRIFT").correlationId(id)
                .detail("TLS v2 | t13d1516h2_8daaf6152771_e5627efa2ab1 | wifi | bound | variation")
                .sourceApp("org.example"));
        TlsInvestigation.review(ctx,id,"Mute this TLS alert for 24 hours");
        assertTrue(TlsInvestigation.isMuted(ctx,id));
        assertFalse(TlsInvestigation.isMuted(ctx,AppIntegrityEngine.digest("different")));
        TlsInvestigation.review(ctx,id,"Revoke mute");
        assertFalse(TlsInvestigation.isMuted(ctx,id));
        assertEquals(3,timeline.tlsHistory(200).size());
    }

    @Test public void cleanScanCannotEraseUnresolvedRisk() throws Exception {
        Context ctx = ApplicationProvider.getApplicationContext();
        ScanReportEntry report = new ScanReportEntry();
        assertFalse(report.hasCoverage());
        report.packagesScanned = 10;
        ScanReportDbHelper.getInstance(ctx).insertReport(report);
        AlertRecord record = new AlertRecord("source-alert",System.currentTimeMillis(),AlertRecord.Severity.HIGH,
                AlertRecord.AlertType.MALWARE,"Test signature","Signature match","org.example");
        ctx.getSharedPreferences("kotsafe_alerts",0).edit()
                .putString("alerts_json",new org.json.JSONArray().put(record.toJson()).toString()).commit();
        DeviceSecurityEngine.DevicePosture posture = DeviceSecurityEngine.evaluate(ctx);
        assertEquals(1,posture.unresolvedHigh);
        assertEquals(Integer.valueOf(100),posture.recentScanScore);
        assertTrue(posture.overallScore <= 49);
    }

    private static AlertRecord pendingDrift() {
        String evidence = "Anomalous TLS/QUIC stack shift (t13d1516h2_8daaf6152771_e5627efa2ab1) contacting example.org";
        return new AlertRecord("old-linkedin",12345,AlertRecord.Severity.HIGH,AlertRecord.AlertType.MALWARE,
                "⚠️ JA4 TLS STACK DRIFT",evidence + " Target: example.org. Pending user confirmation.","com.linkedin.android");
    }

    @Test public void reviewPreservesEvidenceAcrossRestartAndKeepsIndependentRisk() throws Exception {
        Context ctx = ApplicationProvider.getApplicationContext();
        AlertRecord old = pendingDrift();
        AlertRecord other = new AlertRecord("other",12346,AlertRecord.Severity.HIGH,AlertRecord.AlertType.MALWARE,
                "Signature match","Independent finding","com.linkedin.android");
        String original = new org.json.JSONArray().put(old.toJson()).put(other.toJson()).toString();
        ctx.getSharedPreferences("kotsafe_alerts",0).edit().putString("alerts_json",original).commit();
        assertEquals(2,DeviceSecurityEngine.evaluate(ctx).unresolvedHigh);
        assertEquals(1,SocReview.reassess(ctx));
        resetTestStores();
        assertEquals(0,SocReview.reassess(ctx));
        DeviceSecurityEngine.DevicePosture posture = DeviceSecurityEngine.evaluate(ctx);
        assertEquals(1,posture.unresolvedHigh);
        assertEquals(1,posture.reviewedDrift);
        assertTrue(posture.overallScore <= 49);
        assertEquals(original,ctx.getSharedPreferences("kotsafe_alerts",0).getString("alerts_json",""));
        assertEquals(AlertRecord.Severity.LOW,SocReview.currentSeverity(ctx,old));
        old.occurrenceCount++;
        assertEquals(AlertRecord.Severity.HIGH,SocReview.currentSeverity(ctx,old));
    }

    @Test public void onlyDriftLosesHighCapAndReviewDoesNotWhitelist() throws Exception {
        Context ctx = ApplicationProvider.getApplicationContext();
        AlertRecord old = pendingDrift();
        ctx.getSharedPreferences("kotsafe_alerts",0).edit().putString("alerts_json",
                new org.json.JSONArray().put(old.toJson()).toString()).commit();
        assertEquals(1,DeviceSecurityEngine.evaluate(ctx).unresolvedHigh);
        assertEquals(1,SocReview.reassess(ctx));
        assertEquals(0,DeviceSecurityEngine.evaluate(ctx).unresolvedHigh);
        String id = SocReview.reviewKey(old);
        TlsInvestigation.review(ctx,id,"Resolved");
        TlsInvestigation.review(ctx,id,"Reopened");
        assertEquals(0,DeviceSecurityEngine.evaluate(ctx).unresolvedHigh);
        old.message += " Additional signature match";
        assertEquals(AlertRecord.Severity.HIGH,SocReview.currentSeverity(ctx,old));
    }

    @Test public void rejectUnverifiedOrMixedLegacyAlerts() {
        AlertRecord r = pendingDrift();
        assertTrue(SocReview.driftOnly(r));
        String evidence = r.message.split(" Target: ")[0];
        r.message = evidence + " Target: different.org. Pending user confirmation.";
        assertFalse(SocReview.driftOnly(r));
        r.message = "";
        assertFalse(SocReview.driftOnly(r));
        AlertRecord automatic = new AlertRecord("auto",12347,AlertRecord.Severity.HIGH,AlertRecord.AlertType.MALWARE,
                "Autopilot: JA4 TLS STACK DRIFT","Block rule loaded into the active firewall. Target: example.org. " + evidence,"app");
        assertTrue(SocReview.driftOnly(automatic));
        automatic.quarantineRecordId = 11;
        assertFalse(SocReview.driftOnly(automatic));
    }

    @Test public void migrationRetainsOriginalReportAndDeduplicatesRetry() {
        Context ctx = ApplicationProvider.getApplicationContext();
        try (android.database.sqlite.SQLiteDatabase old = ctx.openOrCreateDatabase("scan_reports.db",0,null)) {
            old.execSQL("CREATE TABLE scan_reports(id INTEGER PRIMARY KEY AUTOINCREMENT,timestamp INTEGER,scan_mode TEXT,"
                    + "is_background INTEGER,security_score INTEGER,threats_detected INTEGER,suspicious_detected INTEGER,"
                    + "low_risk_count INTEGER,packages_scanned INTEGER,splits_scanned INTEGER,storage_scanned INTEGER,"
                    + "ips_scanned INTEGER,urls_scanned INTEGER,duration_ms INTEGER,summary TEXT)");
            old.execSQL("INSERT INTO scan_reports VALUES(7,1,'FULL',0,87,1,0,0,3,1,0,0,0,300,'old')");
            old.setVersion(1);
        }
        ScanReportDbHelper db = ScanReportDbHelper.getInstance(ctx);
        ScanReportEntry legacy = db.getLatestReport();
        assertEquals("legacy-7",legacy.runId);
        assertEquals("old",legacy.summary);
        assertEquals(87,legacy.securityScore);
        AntivirusScanEngine.ScanResult result = new AntivirusScanEngine.ScanResult();
        result.totalPackagesScanned = 3;
        ScanReportEntry first = ScanReportEntry.fromScanResult(result,false,100);
        long id = db.insertReport(first);
        result.securityScore = 13;
        assertEquals(id,db.insertReport(ScanReportEntry.fromScanResult(result,false,300)));
        assertEquals(2,db.getAllReports(5).size());
        assertEquals(100,db.getLatestReport().securityScore);
        assertTrue(ScanComparison.compare(legacy,first).contains("unavailable"));
    }

    @Test public void compareDoesNotResolveUnscannedItemsOrShareRawIdentifiers() {
        AntivirusScanEngine.ScanResult a = new AntivirusScanEngine.ScanResult();
        a.totalStorageScanned = 5;
        a.coverage.get("storage_files").checked = 5;
        a.suspiciousDetected = 1;
        AntivirusEvidenceItem item = new AntivirusEvidenceItem();
        item.iocValue = "private.example";
        item.severity = AntivirusEvidenceItem.SEVERITY_SUSPICIOUS;
        a.evidenceList.add(item);
        ScanReportEntry before = ScanReportEntry.fromScanResult(a,false,100);
        before.id = 17;
        before.summary = "private.example";
        AntivirusScanEngine.ScanResult b = new AntivirusScanEngine.ScanResult();
        b.totalPackagesScanned = 5;
        b.coverage.get("applications").checked = 5;
        ScanReportEntry after = ScanReportEntry.fromScanResult(b,false,100);
        String report = ScanComparison.compare(before,after);
        assertTrue(report.contains("#17"));
        assertTrue(report.contains("No longer observed 1"));
        assertFalse(report.contains("private.example"));
        assertFalse(before.findingSnapshot.contains("private.example"));
        item.severity = AntivirusEvidenceItem.SEVERITY_MALICIOUS;
        b.evidenceList.add(item);
        b.threatsDetected = 1;
        assertTrue(ScanComparison.compare(before,ScanReportEntry.fromScanResult(b,false,100))
                .contains("Severity changed 1"));
    }

    @Test public void incompleteRunsNeverDisplaceCompletedHistory() {
        Context ctx = ApplicationProvider.getApplicationContext();
        ScanReportDbHelper db = ScanReportDbHelper.getInstance(ctx);
        for (int i=0; i<6; i++) {
            ScanReportEntry row = new ScanReportEntry();
            row.runId = ScanReportDbHelper.beginAttempt(ctx,"remote/" + i);
            row.timestamp = 1000;
            db.insertReport(row);
        }
        assertNull(db.latestIncomplete());
        String interrupted = ScanReportDbHelper.beginAttempt(ctx,null);
        assertTrue(db.latestIncomplete().startsWith("Unfinished"));
        ScanReportDbHelper.failedAttempt(ctx,interrupted);
        assertTrue(db.latestIncomplete().startsWith("Failed"));
        ScanReportEntry retry = new ScanReportEntry();
        retry.runId = ScanReportDbHelper.beginAttempt(ctx,"remote/4");
        db.insertReport(retry);
        assertEquals(6,db.getAllReports(20).size());
        assertEquals(5,db.getAllReports(5).size());
        assertEquals(1000L,db.getLatestReport().timestamp);
    }

    @Test public void installedPackageDeltasOnlyCompareMatchingIdentities() {
        PackageSnapshot first = new PackageSnapshot(), second = new PackageSnapshot();
        first.append("installation-A","a".repeat(64),new String[]{"READ_SMS"});
        first.append("installation-B","e".repeat(64),new String[]{"A","B"});
        second.append("installation-A","b".repeat(64),new String[]{"RECORD_AUDIO"});
        second.append("installation-B","e".repeat(64),new String[]{"B","A"});
        second.append("different-signer","c".repeat(64),null);
        String result = PackageSnapshot.changes(first.encode(),second.encode());
        assertTrue(result.contains("Matching installations 2"));
        assertTrue(result.contains("hashes changed 1"));
        assertTrue(result.contains("sets changed 1"));
        assertFalse(first.encode().contains("READ_SMS"));
        assertTrue(PackageSnapshot.changes("truncated",second.encode()).contains("unavailable"));
    }

    @Test public void visibleCoverageAndSnapshotSurviveReopen() throws Exception {
        Context ctx = ApplicationProvider.getApplicationContext();
        AntivirusScanEngine.ScanResult result = new AntivirusScanEngine.ScanResult();
        result.totalPackagesScanned = 3;
        result.visiblePackages = 4;
        result.cachedPackages = 1;
        result.unreadablePackages = 1;
        result.packageSnapshot.append("test","d".repeat(64),null);
        ScanReportEntry row = ScanReportEntry.fromScanResult(result,false,500);
        ScanReportDbHelper.getInstance(ctx).insertReport(row);
        resetTestStores();
        ScanReportEntry read = ScanReportDbHelper.getInstance(ctx).getLatestReport();
        assertEquals(row.packageSnapshot,read.packageSnapshot);
        assertTrue(ScanComparison.summary(read).contains("3/4 (75%, including 1 cache-only)"));
        assertTrue(read.coverageNotes.contains("Unreadable apps 1"));
    }

    @Test public void transactionFailureCannotLoseAttemptOrPartialHistory() {
        Context ctx = ApplicationProvider.getApplicationContext();
        ScanReportDbHelper db = ScanReportDbHelper.getInstance(ctx);
        ScanReportEntry row = new ScanReportEntry();
        row.runId = ScanReportDbHelper.beginAttempt(ctx,null);
        android.database.sqlite.SQLiteDatabase sqlite = db.getWritableDatabase();
        sqlite.execSQL("CREATE TRIGGER reject_cleanup BEFORE DELETE ON scan_attempts BEGIN SELECT RAISE(ABORT,'write failed'); END");
        try {
            db.insertReport(row);
            fail("Expected failure");
        } catch (android.database.sqlite.SQLiteException expected) {
            assertNotNull(db.latestIncomplete());
            assertTrue(db.getAllReports(5).isEmpty());
        } finally { sqlite.execSQL("DROP TRIGGER reject_cleanup"); }
        db.insertReport(row);
        assertNull(db.latestIncomplete());
        assertEquals(1,db.getAllReports(5).size());
    }

    @Test public void concurrentRemoteRetryProducesOneRow() throws Exception {
        Context ctx = ApplicationProvider.getApplicationContext();
        ScanReportDbHelper db = ScanReportDbHelper.getInstance(ctx);
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(3);
        try {
            java.util.List<java.util.concurrent.Future<Long>> ids = new java.util.ArrayList<>();
            for (int i=0;i<6;i++) ids.add(pool.submit(() -> {
                ScanReportEntry row = new ScanReportEntry();
                row.runId = ScanReportDbHelper.beginAttempt(ctx,"same-request");
                return db.insertReport(row);
            }));
            for (java.util.concurrent.Future<Long> id : ids)
                assertEquals(ids.get(0).get(10,java.util.concurrent.TimeUnit.SECONDS),
                        id.get(10,java.util.concurrent.TimeUnit.SECONDS));
            assertEquals(1,db.getAllReports(5).size());
            assertNull(db.latestIncomplete());
        } finally { pool.shutdownNow(); }
    }
}
