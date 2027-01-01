package com.kotsafe.security.model;

import android.content.Context;
import org.json.JSONObject;

/** Shared entry point for service and scheduled work. Recovery restarts at a full inspection boundary. */
public final class ScanExecution {
    private static final ThreadLocal<ScanExecution> CURRENT=new ThreadLocal<>();
    final ScanJobRepository jobs;
    final String id;
    long lastWrite;
    String phase="Initializing";
    int stage, current, total;
    long phaseStarted=android.os.SystemClock.elapsedRealtime();
    AntivirusScanEngine.ScanResult result;
    java.util.List<AntivirusEvidenceItem> evidence;
    private ScanExecution(Context context,String id){jobs=new ScanJobRepository(context);this.id=id;}
    public static class Cancelled extends Error {}
    public static ScanExecution current(){return CURRENT.get();}
    public static void attach(AntivirusScanEngine.ScanResult r,java.util.List<AntivirusEvidenceItem> items) {
        ScanExecution e=CURRENT.get();if(e!=null){e.result=r;e.evidence=items;r.runId=e.id;}
    }
    public static ScanConfiguration configuration(Context context, ScanModeConfig.ScanMode mode) {
        ScanExecution e = CURRENT.get();
        return ScanConfiguration.parse(context, mode.name(), e == null ? "{}" : e.jobs.get(e.id).configuration);
    }
    public static String cachePolicy() { ScanExecution e=CURRENT.get();return e==null?"STANDARD":e.jobs.get(e.id).cachePolicy; }
    public static void boundary(){ScanExecution e=CURRENT.get();if(e!=null)e.checkpoint(false);}
    private void persist(boolean force) {
        long now=System.currentTimeMillis();if(!force&&now-lastWrite<1000)return;
        try {
            boolean boundedTraversal=phase.toLowerCase(java.util.Locale.ROOT).contains("storage");
            boolean known=total>0&&!boundedTraversal;
            long elapsed=android.os.SystemClock.elapsedRealtime()-phaseStarted;
            Object phaseEta=known&&current>0&&elapsed>=2000?Math.max(0L,(total-current)*elapsed/current/1000L):JSONObject.NULL;
            JSONObject point=new JSONObject().put("measurement_type",known?"PHASE_ITEM_COUNTS":(boundedTraversal?"BOUNDED_TRAVERSAL":"STAGE_INDICATOR")).put("stage_percent",stage)
            .put("current_phase_processed",current).put("current_phase_total",known?total:JSONObject.NULL)
            .put("configured_item_limit",boundedTraversal?total:JSONObject.NULL).put("phase_eta_seconds",phaseEta)
            .put("remaining",known?Math.max(0,total-current):JSONObject.NULL).put("eta_seconds",JSONObject.NULL)
            .put("recovery_boundary","RESTART_FULL_INSPECTION");
            jobs.checkpoint(id,phase,point,result==null?null:AssessmentPolicy.findings(evidence),result==null?null:result.coverage.json().toString());lastWrite=now;
        }catch(org.json.JSONException failure){throw new IllegalStateException(failure);}
    }
    private void checkpoint(boolean force) {
        ScanJobRepository.Job j=jobs.get(id);
        if("CANCEL_REQUESTED".equals(j.error))throw new Cancelled();
        if(j.state==ScanJobRepository.State.PAUSING){persist(true);jobs.transition(id,ScanJobRepository.State.PAUSED,"Safe item boundary reached");}
        while((j=jobs.get(id)).state==ScanJobRepository.State.PAUSED) {
            if("CANCEL_REQUESTED".equals(j.error))throw new Cancelled();
            try {Thread.sleep(250);}catch(InterruptedException interrupted){Thread.currentThread().interrupt();throw new Cancelled();}
        }
        if(j.state==ScanJobRepository.State.RESUMING)j=jobs.transition(id,ScanJobRepository.State.RUNNING,"Safe checkpoint resumed");
        if(j.state!=ScanJobRepository.State.RUNNING && j.state!=ScanJobRepository.State.INITIALIZING)throw new IllegalStateException("Worker state changed");
        persist(force);
    }
    interface Runner { AntivirusScanEngine.ScanResult run(AntivirusScanEngine.ScanProgressListener callback); }
    public static AntivirusScanEngine.ScanResult run(Context context,String id,AntivirusScanEngine.ScanProgressListener listener) {
        ScanJobRepository.Job job = new ScanJobRepository(context).get(id);
        return runWithEngine(context,id,listener,callback -> AntivirusScanEngine.runScan(context,ScanModeConfig.ScanMode.valueOf(job.mode),callback));
    }
    static AntivirusScanEngine.ScanResult runWithEngine(Context context,String id,AntivirusScanEngine.ScanProgressListener listener,Runner runner) {
        ScanExecution execution=new ScanExecution(context,id);
        if(!execution.jobs.claim(id))return null;
        ScanJobRepository.Job job=execution.jobs.get(id);
        CURRENT.set(execution);long started=android.os.SystemClock.elapsedRealtime();
        try {
            execution.jobs.transition(id,ScanJobRepository.State.RUNNING,"Engine initialized");
            AntivirusScanEngine.ScanProgressListener callbacks=new AntivirusScanEngine.ScanProgressListener(){
                public void onPhaseChanged(String name,int percent){execution.phase=name;execution.phaseStarted=android.os.SystemClock.elapsedRealtime();execution.stage=percent;execution.current=0;execution.total=0;execution.checkpoint(true);if(listener!=null)listener.onPhaseChanged(name,percent);}
                public void onFileProgress(String name,int count,int total){execution.current=count;execution.total=total;execution.checkpoint(false);if(listener!=null)listener.onFileProgress(name,count,total);}
            };
            AntivirusScanEngine.ScanResult result=runner.run(callbacks);
            execution.result=result;execution.evidence=result.evidenceList;execution.checkpoint(true);
            finish(context,execution,started,false);
            return result;
        }catch(Cancelled cancelled){
            if(execution.result!=null){execution.result.coverage.partial=true;
                int[] counts=AntivirusScanEngine.outstanding(execution.evidence);execution.result.threatsDetected=counts[0];execution.result.suspiciousDetected=counts[1];
                execution.result.securityScore=Math.max(0,100-counts[0]*30-counts[1]*8);finish(context,execution,started,true);}
            else execution.jobs.transition(id,ScanJobRepository.State.CANCELLED,"Cancelled before evidence");
            return null;
        }catch(RuntimeException failure){
            try {execution.persist(true);}catch(RuntimeException checkpointFailure){failure.addSuppressed(checkpointFailure);}
            execution.jobs.fail(id,"SCAN_EXECUTION_OR_PERSISTENCE_FAILED");throw failure;
        }finally{CURRENT.remove();}
    }
    private static void finish(Context context,ScanExecution e,long started,boolean cancelled) {
        e.persist(true);e.jobs.transition(e.id,ScanJobRepository.State.FINALIZING,"Persisting finalized evidence");
        ScanJobRepository.Job j=e.jobs.get(e.id);
        e.result.evidenceList=e.evidence;
        ScanReportEntry report=ScanReportEntry.fromScanResult(e.result,!"LOCAL".equals(j.origin),Math.max(1,android.os.SystemClock.elapsedRealtime()-started));
        ScanJobRepository.State terminal=cancelled?ScanJobRepository.State.CANCELLED:(AssessmentPolicy.isPartial(report)?ScanJobRepository.State.PARTIAL:ScanJobRepository.State.COMPLETED);
        e.jobs.finalizeReport(e.id,report,terminal);
    }
}
