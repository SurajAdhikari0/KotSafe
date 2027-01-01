package com.kotsafe.security.model;

import android.app.Application;
import android.content.Context;
import androidx.test.core.app.ApplicationProvider;
import org.junit.*;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(application=Application.class,sdk=34,manifest=Config.NONE)
public class ScanJobRepositoryTest {
    Context context;ScanJobRepository jobs;ScanReportDbHelper reports;
    @Before public void setup() throws Exception {
        context=ApplicationProvider.getApplicationContext();reset();context.deleteDatabase("scan_reports.db");
        reports=ScanReportDbHelper.getInstance(context);jobs=new ScanJobRepository(context);
    }
    @After public void reset() throws Exception {
        java.lang.reflect.Field field=ScanReportDbHelper.class.getDeclaredField("sInstance");field.setAccessible(true);
        ScanReportDbHelper old=(ScanReportDbHelper)field.get(null);if(old!=null)old.close();field.set(null,null);
    }
    ScanJobRepository.Job create(String request){return jobs.create("MCP","operation-"+request,request,"QUICK","{}","STANDARD");}
    void running(String id){assertTrue(jobs.claim(id));jobs.transition(id,ScanJobRepository.State.RUNNING,"test");}
    @Test public void durableAcceptancePreservesIndependentIdentifiersAcrossReopen() throws Exception {
        ScanJobRepository.Job j=create("request-A");assertEquals(ScanJobRepository.State.QUEUED,j.state);java.util.UUID.fromString(j.id);
        reset();jobs=new ScanJobRepository(context);ScanJobRepository.Job read=jobs.get(j.id);
        assertEquals(j.id,read.id);assertEquals("operation-request-A",read.operationId);assertEquals("request-A",read.requestId);assertEquals("MCP",read.origin);
    }
    @Test public void retriesReturnSameJobAndConflictingArgumentsFail(){
        ScanJobRepository.Job j=create("A");assertEquals(j.id,create("A").id);assertEquals(1,jobs.list(20,0).size());
        assertThrows(IllegalArgumentException.class,()->jobs.create("MCP","operation-A","A","FULL","{}","STANDARD"));
    }
    @Test public void localAndScheduledOriginsHaveNoOperation(){
        for(String origin:new String[]{"LOCAL","SCHEDULED"}){ScanJobRepository.Job j=jobs.create(origin,null,origin,"FULL","{}","STANDARD");assertNull(j.operationId);assertEquals(origin,j.origin);}
    }
    @Test public void oneWorkerAcrossLocalScheduledAndRemoteJobs(){
        ScanJobRepository.Job local=jobs.create("LOCAL",null,null,"FULL","{}","STANDARD");ScanJobRepository.Job remote=create("B");
        assertTrue(jobs.claim(local.id));assertFalse(jobs.claim(local.id));assertFalse(jobs.claim(remote.id));
        jobs.fail(local.id,"TEST");assertTrue(jobs.claim(remote.id));
    }
    @Test public void invalidTransitionsAndTerminalRestartRejected(){
        ScanJobRepository.Job j=create("C");assertThrows(IllegalStateException.class,()->jobs.transition(j.id,ScanJobRepository.State.PAUSED,"invalid"));
        jobs.control(j.id,"CANCEL");assertThrows(IllegalStateException.class,()->jobs.transition(j.id,ScanJobRepository.State.RUNNING,"invalid"));
        assertFalse(jobs.claim(j.id));assertEquals(ScanJobRepository.State.CANCELLED,jobs.control(j.id,"CANCEL").state);
    }
    @Test public void exactCorrelationAndReportAssociationCommitTogether(){
        ScanJobRepository.Job j=create("D");running(j.id);jobs.transition(j.id,ScanJobRepository.State.FINALIZING,"test");
        ScanReportEntry report=new ScanReportEntry();report.packagesScanned=1;
        long id=jobs.finalizeReport(j.id,report,ScanJobRepository.State.COMPLETED);
        ScanReportEntry read=reports.getReportForJob(j.id);assertEquals(id,read.id);assertEquals(j.id,read.scanJobId);assertEquals(j.operationId,read.originOperationId);
        assertEquals("MCP",read.originType);assertEquals(id,jobs.get(j.id).reportId);assertEquals(ScanJobRepository.State.COMPLETED,jobs.get(j.id).state);
        assertEquals(id,jobs.finalizeReport(j.id,report,ScanJobRepository.State.COMPLETED));assertEquals(1,reports.history(20,0).size());
    }
    @Test public void reportFailureDoesNotDeclareCompletionOrLoseCheckpoint() throws Exception {
        ScanJobRepository.Job j=create("E");running(j.id);jobs.checkpoint(j.id,"apps",new org.json.JSONObject().put("count",1),"[]",null);
        jobs.transition(j.id,ScanJobRepository.State.FINALIZING,"test");
        reports.getWritableDatabase().execSQL("CREATE TRIGGER reject_report BEFORE INSERT ON scan_reports BEGIN SELECT RAISE(ABORT,'fixture'); END");
        assertThrows(android.database.sqlite.SQLiteException.class,()->jobs.finalizeReport(j.id,new ScanReportEntry(),ScanJobRepository.State.COMPLETED));
        assertEquals(ScanJobRepository.State.FINALIZING,jobs.get(j.id).state);assertEquals(0,jobs.get(j.id).reportId);assertTrue(reports.history(20,0).isEmpty());assertNotNull(jobs.get(j.id).checkpoint);
    }
    @Test public void associationFailureRollsBackReportInsert(){
        ScanJobRepository.Job j=create("F");running(j.id);jobs.transition(j.id,ScanJobRepository.State.FINALIZING,"test");
        reports.getWritableDatabase().execSQL("CREATE TRIGGER reject_association BEFORE UPDATE OF report_id ON scan_jobs BEGIN SELECT RAISE(ABORT,'fixture'); END");
        assertThrows(android.database.sqlite.SQLiteException.class,()->jobs.finalizeReport(j.id,new ScanReportEntry(),ScanJobRepository.State.COMPLETED));assertTrue(reports.history(20,0).isEmpty());
        assertEquals(ScanJobRepository.State.FINALIZING,jobs.get(j.id).state);
    }
    @Test public void processDeathIsInterruptedAndNeverCompleted(){
        ScanJobRepository.Job j=create("G");running(j.id);
        reports.getWritableDatabase().execSQL("UPDATE scan_jobs SET worker_token='previous-process' WHERE job_id=?",new Object[]{j.id});
        jobs.recoverAbandoned();assertEquals(ScanJobRepository.State.INTERRUPTED,jobs.get(j.id).state);assertEquals(0,jobs.get(j.id).reportId);
        jobs.control(j.id,"RESUME");assertTrue(jobs.claim(j.id));assertEquals(1,jobs.get(j.id).recoveryAttempts);
    }
    @Test public void originalIdentityCannotBeOverwritten(){
        ScanJobRepository.Job j=create("H");assertThrows(android.database.sqlite.SQLiteException.class,()->reports.getWritableDatabase().execSQL("UPDATE scan_jobs SET origin_operation_id='replacement' WHERE job_id=?",new Object[]{j.id}));
    }
    @Test public void pauseResumeRequestsPersistAndAreIdempotent(){
        ScanJobRepository.Job j=create("I");running(j.id);assertEquals(ScanJobRepository.State.PAUSING,jobs.control(j.id,"PAUSE").state);
        assertEquals(ScanJobRepository.State.PAUSING,jobs.control(j.id,"PAUSE").state);jobs.transition(j.id,ScanJobRepository.State.PAUSED,"checkpoint");
        assertEquals(ScanJobRepository.State.RESUMING,jobs.control(j.id,"RESUME").state);assertEquals(ScanJobRepository.State.RESUMING,jobs.control(j.id,"RESUME").state);
    }
    @Test public void legacyCorrelationRemainsUnknown(){
        ScanReportEntry legacy=new ScanReportEntry();legacy.runId="remote-historical-digest";reports.insertReport(legacy);ScanReportEntry read=reports.getLatestReport();
        assertNull(read.scanJobId);assertNull(read.originOperationId);assertEquals("UNKNOWN",read.originType);assertEquals(legacy.runId,read.runId);
    }
}
