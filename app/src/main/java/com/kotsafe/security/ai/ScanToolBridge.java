package com.kotsafe.security.ai;

import android.content.Context;
import com.kotsafe.security.model.*;
import com.kotsafe.security.services.AntivirusScanService;
import org.json.*;
import java.util.*;

/** Bounded projections over the shared job repository; never reads arbitrary paths or file contents. */
final class ScanToolBridge {
    static String binding(Context context) {
        try {JSONObject session=new ChatGptDeviceSession(context).read();return session==null?null:session.getString("device_id");}
        catch(Exception unavailable){return null;}
    }
    static boolean visible(Context context,ScanJobRepository.Job job) {
        if(!"MCP".equals(job.origin))return true;
        try {
            JSONObject session=new ChatGptDeviceSession(context).read();
            return session!=null&&job.deviceBinding!=null&&job.deviceBinding.equals(session.optString("device_id"));
        } catch(Exception unavailable) { return false; }
    }
    static boolean visibleReport(Context context,ScanReportEntry report) {
        if(report==null)return false;
        try {return report.scanJobId==null || visible(context,new ScanJobRepository(context).get(report.scanJobId));}
        catch(IllegalArgumentException missing){return false;}
    }
    static ScanReportEntry latestVisible(Context context, boolean valid) {
        ScanReportDbHelper reports=ScanReportDbHelper.getInstance(context);
        for(int offset=0;offset<=100000;offset+=20){List<ScanReportEntry> rows=reports.historyForBinding(20,offset,binding(context),true);
            for(ScanReportEntry row:rows) if(visibleReport(context,row) && (!valid || (row.hasCoverage()&&!AssessmentPolicy.isPartial(row))))return row;
            if(rows.size()<20)return null;
        }
        return null;
    }
    private static int integer(JSONObject input,String key,int fallback,int maximum) throws Exception {
        Object value=input.has(key)?input.get(key):fallback;
        if(!(value instanceof Integer)||((Integer)value)<("limit".equals(key)?1:0)||((Integer)value)>maximum)throw new IllegalArgumentException("Invalid page");return (Integer)value;
    }
    private static JSONObject page(JSONArray rows,int next) throws Exception {return new JSONObject().put("schema_version",1).put("items",rows).put("next_offset",next<0?JSONObject.NULL:next);}
    static JSONObject run(Context context,String action,JSONObject args) throws Exception {
        ScanJobRepository repository=new ScanJobRepository(context);ScanReportDbHelper reports=ScanReportDbHelper.getInstance(context);
        int limit=integer(args,"limit",5,20),offset=integer(args,"offset",0,100000);
        if("get_antivirus_diagnostics".equals(action)) {
            // Queries must succeed before readiness can be asserted.
            repository.list(1,0);ScanJobRepository.Job active=repository.active();if(active!=null&&!visible(context,active))active=null;
            ScanReportEntry latest=latestVisible(context,false);
            JSONObject coverage=visibleReport(context,latest)&&latest.assessmentJson!=null?new JSONObject(latest.assessmentJson):null;
            return new JSONObject().put("schema_version",1).put("database_ready",true).put("active_scan",active==null?JSONObject.NULL:new JSONObject().put("scan_job_id",active.id).put("state",active.state.name()).put("current_phase",active.phase==null?JSONObject.NULL:active.phase).put("heartbeat_timestamp_ms",active.heartbeat).put("stalled",active.json(System.currentTimeMillis()).getBoolean("stalled")).put("recovery_attempts",active.recoveryAttempts))
                .put("supported_scan_modes",new JSONArray(Arrays.asList("QUICK","FULL","DEEP","CUSTOM")))
                .put("cache_policies",new JSONArray(Arrays.asList("STANDARD","FRESH","ADAPTIVE")))
                .put("recovery_policy","Interrupted execution requires approved resume; restart full inspection; prior checkpoint evidence retained. Android may deny background launch.")
                .put("cache_statistics",coverage==null?JSONObject.NULL:coverage.opt("cache_statistics"))
                .put("coverage_available",coverage!=null);
        }
        if("list_scan_jobs".equals(action)) {
            JSONArray items=new JSONArray();int cursor=offset;boolean more=true;
            while(items.length()<limit && cursor<=100000){List<ScanJobRepository.Job> rows=repository.listForBinding(1,cursor,binding(context));if(rows.isEmpty()){more=false;break;}ScanJobRepository.Job job=rows.get(0);
                if(visible(context,job)){JSONObject item=job.json(System.currentTimeMillis());if((items.toString()+item.toString()).getBytes(java.nio.charset.StandardCharsets.UTF_8).length>11000)break;items.put(item);}cursor++;}
            return page(items,more?cursor:-1);
        }
        if("get_scan_history".equals(action)) {
            JSONArray items=new JSONArray();int cursor=offset;boolean more=true;
            while(items.length()<limit&&cursor<=100000){List<ScanReportEntry> rows=reports.historyForBinding(1,cursor,binding(context),false);if(rows.isEmpty()){more=false;break;}ScanReportEntry report=rows.get(0);
                if(visibleReport(context,report)){JSONObject item=ChatGptSocBridge.scanCounts(report);if((items.toString()+item.toString()).getBytes(java.nio.charset.StandardCharsets.UTF_8).length>11000)break;items.put(item);}cursor++;}
            return page(items,more?cursor:-1);
        }
        String id=args.getString("scan_job_id");if(!id.matches("[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"))throw new IllegalArgumentException("Invalid scan job");
        ScanJobRepository.Job job=repository.get(id);if(!visible(context,job))throw new IllegalArgumentException("Scan job unavailable");
        if("control_scan".equals(action)) {
            job=repository.control(id,args.getString("command"));
            if((job.state==ScanJobRepository.State.RESUMING||job.state==ScanJobRepository.State.QUEUED)&&job.worker==null) {
                try{AntivirusScanService.startJob(context,id);}catch(RuntimeException restricted){repository.transition(id,ScanJobRepository.State.INTERRUPTED,"Android denied execution; open app to resume");}
                job=repository.get(id);
            }
        }
        if("get_scan_status".equals(action)||"control_scan".equals(action)) {
            // Scans permission exposes association only. Assessment data requires Reports permission.
            return new JSONObject().put("schema_version",1).put("job",job.json(System.currentTimeMillis()));
        }
        if("get_scan_findings".equals(action)) {
            ScanReportEntry report=reports.getReportForJob(id);String evidence=report==null?job.evidence:report.findingsJson;
            JSONArray all=evidence==null?new JSONArray():new JSONArray(evidence),items=new JSONArray();int end=Math.min(all.length(),offset+limit);
            for(int i=offset;i<end;i++)items.put(all.getJSONObject(i));return page(items,end<all.length()?end:-1);
        }
        throw new IllegalArgumentException("Unsupported scan action");
    }
}
