package com.kotsafe.security.model;

import android.app.Application;
import android.content.Context;
import androidx.test.core.app.ApplicationProvider;
import org.json.JSONObject;
import org.junit.*;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(application=Application.class,sdk=34,manifest=Config.NONE)
public class AssessmentPolicyTest {
    @Test public void historicalFiveRetainsRawScoreButEffectiveScoresAreNull() throws Exception {
        ScanReportEntry r=new ScanReportEntry();r.id=5;r.securityScore=100;
        JSONObject out=AssessmentPolicy.project(r);assertTrue(out.isNull("score"));assertTrue(out.isNull("security_score"));
        assertEquals("UNKNOWN",out.getString("security_outcome"));assertEquals("SCAN_NO_COVERAGE",out.getString("error_code"));assertFalse(out.getBoolean("coverage_recorded"));assertEquals(100,r.securityScore);
    }
    @Test public void positiveCountersCannotValidateNewEvidence() {
        ScanReportEntry r=new ScanReportEntry();r.packagesScanned=20;r.assessmentJson=new ScanCoverage().json().toString();assertFalse(r.hasCoverage());
    }
    @Test public void corruptedCoverageIsUnknown(){ScanReportEntry r=new ScanReportEntry();r.packagesScanned=9;r.assessmentJson="broken";assertFalse(r.hasCoverage());assertEquals("UNKNOWN",AssessmentPolicy.outcome(r));}
    @Test public void suspiciousNeverBecomesClean(){ScanReportEntry r=new ScanReportEntry();r.packagesScanned=1;r.suspiciousDetected=1;assertEquals("SUSPICIOUS",AssessmentPolicy.outcome(r));}
    @Test public void maliciousEvidenceSurvivesIncompleteCategories(){ScanReportEntry r=new ScanReportEntry();r.threatsDetected=1;assertEquals("THREATS_DETECTED",AssessmentPolicy.outcome(r));assertNull(AssessmentPolicy.score(r));}
    @Test public void partialCoverageCannotPublishCleanNotification(){
        AntivirusScanEngine.ScanResult r=new AntivirusScanEngine.ScanResult();r.coverage.get("base_apks").checked=1;r.coverage.partial=true;
        assertEquals("PARTIAL",AssessmentPolicy.outcome(AssessmentPolicy.fromResult(r)));assertFalse(AssessmentPolicy.mayPublishCleanCompletion(r));
    }
    @Test public void noCoverageExportCannotPrint100OutOf100(){
        String markdown=AntivirusScanEngine.generateAuditReport(null,new AntivirusScanEngine.ScanResult());assertTrue(markdown.contains("**Security Score:** Unknown"));assertFalse(markdown.contains("**Security Score:** 100/100"));
    }
    @Test public void zeroCoverageCannotPublishCleanNotification(){assertFalse(AssessmentPolicy.mayPublishCleanCompletion(new AntivirusScanEngine.ScanResult()));}
    @Test public void checkedCurrentEvidenceCanProduceCleanAssessment(){
        AntivirusScanEngine.ScanResult r=new AntivirusScanEngine.ScanResult();r.coverage.get("base_apks").checked=1;assertEquals("CLEAN",AssessmentPolicy.outcome(AssessmentPolicy.fromResult(r)));
    }
    @Test public void latestValidSelectionDoesNotUseLatestInvalidReport() throws Exception {
        Context context=ApplicationProvider.getApplicationContext();java.lang.reflect.Field field=ScanReportDbHelper.class.getDeclaredField("sInstance");field.setAccessible(true);
        ScanReportDbHelper prior=(ScanReportDbHelper)field.get(null);if(prior!=null)prior.close();field.set(null,null);context.deleteDatabase("scan_reports.db");
        ScanReportDbHelper db=ScanReportDbHelper.getInstance(context);
        ScanReportEntry valid=new ScanReportEntry();valid.timestamp=100;valid.packagesScanned=1;db.insertReport(valid);
        ScanReportEntry invalid=new ScanReportEntry();invalid.timestamp=200;db.insertReport(invalid);
        assertEquals(invalid.id,db.getLatestReport().id);assertEquals(valid.id,db.getLatestValidAssessment().id);assertEquals(2,db.history(20,0).size());
        db.close();field.set(null,null);
    }
}
