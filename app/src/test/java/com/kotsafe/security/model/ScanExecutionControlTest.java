package com.kotsafe.security.model;
import android.app.Application;
import android.content.Context;
import androidx.test.core.app.ApplicationProvider;
import java.util.concurrent.*;
import org.junit.*;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import static org.junit.Assert.*;
@RunWith(RobolectricTestRunner.class)
@Config(application=Application.class,sdk=34,manifest=Config.NONE)
public class ScanExecutionControlTest {
    Context context;ScanJobRepository jobs;ExecutorService pool;
    @Before public void setup() throws Exception {context=ApplicationProvider.getApplicationContext();reset();context.deleteDatabase("scan_reports.db");jobs=new ScanJobRepository(context);pool=Executors.newSingleThreadExecutor();}
    @After public void reset() throws Exception {if(pool!=null)pool.shutdownNow();java.lang.reflect.Field f=ScanReportDbHelper.class.getDeclaredField("sInstance");f.setAccessible(true);ScanReportDbHelper old=(ScanReportDbHelper)f.get(null);if(old!=null)old.close();f.set(null,null);}
    static void await(CountDownLatch gate){try{if(!gate.await(10,TimeUnit.SECONDS))throw new IllegalStateException("Fixture timed out");}catch(InterruptedException e){Thread.currentThread().interrupt();throw new IllegalStateException(e);}}
    @Test public void pauseStopsAtActualBoundaryResumeCompletesAndHeartbeatPersists() throws Exception {
        ScanJobRepository.Job job=jobs.create("LOCAL",null,null,"QUICK","{}","STANDARD");CountDownLatch inspected=new CountDownLatch(1),next=new CountDownLatch(1);
        Future<AntivirusScanEngine.ScanResult> worker=pool.submit(()->ScanExecution.runWithEngine(context,job.id,null,callback->{
            AntivirusScanEngine.ScanResult r=new AntivirusScanEngine.ScanResult();ScanExecution.attach(r,r.evidenceList);r.coverage.get("base_apks").checked=1;
            callback.onFileProgress("fixture",1,2);inspected.countDown();await(next);ScanExecution.boundary();r.coverage.get("base_apks").checked=2;return r;
        }));
        await(inspected);assertTrue(jobs.get(job.id).heartbeat>0);jobs.control(job.id,"PAUSE");next.countDown();
        long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(5);while(jobs.get(job.id).state!=ScanJobRepository.State.PAUSED&&System.nanoTime()<deadline)Thread.sleep(10);
        assertEquals(ScanJobRepository.State.PAUSED,jobs.get(job.id).state);assertFalse(worker.isDone());assertNotNull(jobs.get(job.id).checkpoint);
        jobs.control(job.id,"RESUME");assertNotNull(worker.get(10,TimeUnit.SECONDS));assertEquals(ScanJobRepository.State.COMPLETED,jobs.get(job.id).state);assertTrue(jobs.get(job.id).reportId>0);
    }
    @Test public void cancelAcknowledgesBoundaryAndPreservesPartialEvidence() throws Exception {
        ScanJobRepository.Job job=jobs.create("LOCAL",null,null,"QUICK","{}","STANDARD");CountDownLatch inspected=new CountDownLatch(1),next=new CountDownLatch(1);
        Future<AntivirusScanEngine.ScanResult> worker=pool.submit(()->ScanExecution.runWithEngine(context,job.id,null,callback->{
            AntivirusScanEngine.ScanResult r=new AntivirusScanEngine.ScanResult();ScanExecution.attach(r,r.evidenceList);r.coverage.get("base_apks").checked=1;
            AntivirusEvidenceItem finding=new AntivirusEvidenceItem();finding.severity="SUSPICIOUS";r.evidenceList.add(finding);
            callback.onFileProgress("fixture",1,2);inspected.countDown();await(next);ScanExecution.boundary();fail("Cancelled inspection continued");return r;
        }));await(inspected);jobs.control(job.id,"CANCEL");next.countDown();assertNull(worker.get(10,TimeUnit.SECONDS));
        assertEquals(ScanJobRepository.State.CANCELLED,jobs.get(job.id).state);ScanReportEntry report=ScanReportDbHelper.getInstance(context).getReportForJob(job.id);
        assertNotNull(report);assertEquals(1,report.suspiciousDetected);assertTrue(report.findingsJson.contains("SUSPICIOUS"));
    }
    @Test public void persistenceFailureCannotReturnSuccessfulExecution() {
        ScanJobRepository.Job job=jobs.create("LOCAL",null,null,"QUICK","{}","STANDARD");
        ScanReportDbHelper.getInstance(context).getWritableDatabase().execSQL("CREATE TRIGGER no_report BEFORE INSERT ON scan_reports BEGIN SELECT RAISE(ABORT,'fixture'); END");
        assertThrows(android.database.sqlite.SQLiteException.class,()->ScanExecution.runWithEngine(context,job.id,null,callback->{AntivirusScanEngine.ScanResult r=new AntivirusScanEngine.ScanResult();ScanExecution.attach(r,r.evidenceList);return r;}));
        assertEquals(ScanJobRepository.State.FAILED,jobs.get(job.id).state);assertEquals(0,jobs.get(job.id).reportId);
    }
}
