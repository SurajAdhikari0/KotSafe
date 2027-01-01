package com.kotsafe.security.ai;
import android.app.Application;
import android.content.Context;
import androidx.test.core.app.ApplicationProvider;
import com.kotsafe.security.model.*;
import org.json.JSONObject;
import org.junit.*;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import static org.junit.Assert.*;
@RunWith(RobolectricTestRunner.class)
@Config(application=Application.class,sdk=34,manifest=Config.NONE)
public class ScanReportLifecycleProjectionTest {
    Context context; ScanJobRepository jobs; ScanReportDbHelper reports;
    @Before public void setup() throws Exception {
        context=ApplicationProvider.getApplicationContext();reset();context.deleteDatabase("scan_reports.db");reports=ScanReportDbHelper.getInstance(context);jobs=new ScanJobRepository(context);
        ScanReportEntry previous=new ScanReportEntry();previous.id=5;previous.packagesScanned=1;reports.insertReport(previous);
    }
    @After public void reset() throws Exception {java.lang.reflect.Field f=ScanReportDbHelper.class.getDeclaredField("sInstance");f.setAccessible(true);ScanReportDbHelper h=(ScanReportDbHelper)f.get(null);if(h!=null)h.close();f.set(null,null);}
    @Test public void queuedJobCannotBorrowPreviousReportOrImplyCompletion() throws Exception {
        ScanJobRepository.Job j=jobs.create("LOCAL",null,"req","QUICK","{}","STANDARD");
        JSONObject generic=ChatGptSocBridge.getSecurityReport(context);assertTrue(generic.getBoolean("is_previous_assessment"));assertFalse(generic.getBoolean("active_scan_completed"));
        JSONObject requested=ChatGptSocBridge.getSecurityReport(context,j.id);assertFalse(requested.getBoolean("report_available"));assertTrue(requested.isNull("requested_job_report"));assertFalse(requested.getBoolean("active_scan_completed"));
    }
    @Test public void failedWorkerDoesNotImplyScanCompletion() throws Exception {
        ScanJobRepository.Job j=jobs.create("LOCAL",null,null,"FULL","{}","STANDARD");jobs.fail(j.id,"FIXTURE");assertFalse(ChatGptSocBridge.getSecurityReport(context).getBoolean("active_scan_completed"));
    }
    @Test public void unknownLegacyRunDoesNotInventOriginalIds() throws Exception {
        ScanReportEntry old=new ScanReportEntry();old.runId="remote-unverified-digest";JSONObject projected=ChatGptSocBridge.scanCounts(old);
        assertTrue(projected.isNull("scan_job_id"));assertTrue(projected.isNull("origin_operation_id"));assertEquals("UNKNOWN",projected.getString("origin_type"));
    }
}
