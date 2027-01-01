package com.kotsafe.security.ai;
import android.app.Application;
import android.content.Context;
import androidx.test.core.app.ApplicationProvider;
import com.kotsafe.security.model.*;
import org.json.*;
import org.junit.*;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import static org.junit.Assert.*;
@RunWith(RobolectricTestRunner.class)
@Config(application=Application.class,sdk=34,manifest=Config.NONE)
public class ScanToolBridgeTest {
    Context context;ScanJobRepository jobs;
    @Before public void setup() throws Exception {context=ApplicationProvider.getApplicationContext();reset();context.deleteDatabase("scan_reports.db");jobs=new ScanJobRepository(context);}
    @After public void reset() throws Exception {java.lang.reflect.Field f=ScanReportDbHelper.class.getDeclaredField("sInstance");f.setAccessible(true);ScanReportDbHelper old=(ScanReportDbHelper)f.get(null);if(old!=null)old.close();f.set(null,null);}
    ScanJobRepository.Job local(){return jobs.create("LOCAL",null,null,"QUICK","{}","STANDARD");}
    @Test public void exactJobStatusDoesNotBorrowPriorReport() throws Exception {
        ScanReportEntry old=new ScanReportEntry();old.packagesScanned=4;ScanReportDbHelper.getInstance(context).insertReport(old);
        ScanJobRepository.Job job=local();JSONObject status=ScanToolBridge.run(context,"get_scan_status",new JSONObject().put("scan_job_id",job.id)).getJSONObject("job");
        assertEquals(job.id,status.getString("scan_job_id"));assertEquals("QUEUED",status.getString("state"));assertFalse(status.getBoolean("report_available"));assertFalse(status.has("report"));
    }
    @Test public void authorizedControlIsFunctionalAndRepeatedCancelIsIdempotent() throws Exception {
        ScanJobRepository.Job job=local();JSONObject args=new JSONObject().put("scan_job_id",job.id).put("command","CANCEL");
        for(int i=0;i<2;i++)assertEquals("CANCELLED",ScanToolBridge.run(context,"control_scan",args).getJSONObject("job").getString("state"));
        assertEquals(ScanJobRepository.State.CANCELLED,jobs.get(job.id).state);
    }
    @Test public void jobsAndHistoryArePaginatedWithoutDeletion() throws Exception {
        for(int i=0;i<7;i++){local();ScanReportEntry report=new ScanReportEntry();report.packagesScanned=1;ScanReportDbHelper.getInstance(context).insertReport(report);}
        JSONObject first=ScanToolBridge.run(context,"list_scan_jobs",new JSONObject().put("limit",3));assertEquals(3,first.getJSONArray("items").length());assertEquals(3,first.getInt("next_offset"));
        JSONObject next=ScanToolBridge.run(context,"get_scan_history",new JSONObject().put("limit",3).put("offset",3));assertEquals(3,next.getJSONArray("items").length());assertEquals(7,ScanReportDbHelper.getInstance(context).history(20,0).size());
    }
    @Test public void exactFindingsComeFromJobCheckpointAndExcludePrivateData() throws Exception {
        ScanJobRepository.Job job=local();assertTrue(jobs.claim(job.id));jobs.transition(job.id,ScanJobRepository.State.RUNNING,"fixture");
        AntivirusEvidenceItem item=new AntivirusEvidenceItem();item.severity="SUSPICIOUS";item.filePath="/private/path";item.title="sensitive filename";
        String evidence=AssessmentPolicy.findings(java.util.Collections.singletonList(item));jobs.checkpoint(job.id,"apps",new JSONObject(),evidence,null);
        JSONObject out=ScanToolBridge.run(context,"get_scan_findings",new JSONObject().put("scan_job_id",job.id));assertEquals(1,out.getJSONArray("items").length());assertFalse(out.toString().contains("/private/path"));assertFalse(out.toString().contains("sensitive filename"));
    }
    @Test public void diagnosticsReflectActualDatabaseAndDoNotInventCoverage() throws Exception {
        JSONObject out=ScanToolBridge.run(context,"get_antivirus_diagnostics",new JSONObject());assertTrue(out.getBoolean("database_ready"));assertFalse(out.getBoolean("coverage_available"));assertTrue(out.isNull("cache_statistics"));assertEquals(4,out.getJSONArray("supported_scan_modes").length());
    }
    @Test public void foreignPairingCannotReadOrControlRemoteJob() throws Exception {
        ScanJobRepository.Job foreign=jobs.create("MCP","op","request","QUICK","{}","STANDARD","other-device-pairing");
        for(String action:new String[]{"get_scan_status","control_scan","get_scan_findings"})assertThrows(IllegalArgumentException.class,()->ScanToolBridge.run(context,action,new JSONObject().put("scan_job_id",foreign.id).put("command","CANCEL")));
        assertEquals(0,ScanToolBridge.run(context,"list_scan_jobs",new JSONObject()).getJSONArray("items").length());
    }
    @Test public void controlsKeepExistingApprovalPolicy() {
        ChatGptAccessSettings access=new ChatGptAccessSettings(context);assertTrue(ChatGptDeviceAgent.requiresLocalApproval("control_scan",access));
    }
}
