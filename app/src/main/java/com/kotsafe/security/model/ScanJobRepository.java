package com.kotsafe.security.model;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import org.json.JSONObject;
import org.json.JSONArray;
import java.util.*;

/** Durable scan admission, ownership and transitions. All times are epoch milliseconds. */
public final class ScanJobRepository {
    public enum State { QUEUED, INITIALIZING, RUNNING, PAUSING, PAUSED, RESUMING,
        FINALIZING, COMPLETED, PARTIAL, FAILED, CANCELLED, INTERRUPTED }
    private static final Set<State> TERMINAL = EnumSet.of(State.COMPLETED,State.PARTIAL,State.FAILED,State.CANCELLED);
    private static final String ACTIVE = "'INITIALIZING','RUNNING','PAUSING','PAUSED','RESUMING','FINALIZING'";
    private static final String PROCESS = UUID.randomUUID().toString();
    private final ScanReportDbHelper helper;
    private final Context context;
    public ScanJobRepository(Context context) { this.context=context.getApplicationContext(); helper = ScanReportDbHelper.getInstance(context); }
    static void migrate(SQLiteDatabase db) {
        db.execSQL("ALTER TABLE scan_reports ADD COLUMN origin_type TEXT NOT NULL DEFAULT 'UNKNOWN'");
        db.execSQL("ALTER TABLE scan_reports ADD COLUMN assessment_json TEXT");
        db.execSQL("ALTER TABLE scan_reports ADD COLUMN findings_json TEXT");
        String[] columns = {"origin_type TEXT NOT NULL DEFAULT 'UNKNOWN'", "device_binding TEXT", "scan_configuration TEXT NOT NULL DEFAULT '{}'",
            "cache_policy TEXT NOT NULL DEFAULT 'STANDARD'", "progress_measurement_type TEXT NOT NULL DEFAULT 'UNAVAILABLE'",
            "checkpoint_json TEXT", "updated_at INTEGER NOT NULL DEFAULT 0", "recovery_attempts INTEGER NOT NULL DEFAULT 0",
            "schema_version INTEGER NOT NULL DEFAULT 1", "worker_slot INTEGER NOT NULL DEFAULT 1 CHECK(worker_slot=1)", "worker_token TEXT", "evidence_json TEXT", "coverage_json TEXT"};
        for (String column : columns) db.execSQL("ALTER TABLE scan_jobs ADD COLUMN " + column);
        // Legacy unused rows have unknown origin. Never infer original metadata from a run prefix.
        db.execSQL("CREATE UNIQUE INDEX scan_report_job_unique ON scan_reports(scan_job_id) WHERE scan_job_id IS NOT NULL");
        db.execSQL("CREATE UNIQUE INDEX scan_operation_unique ON scan_jobs(origin_operation_id) WHERE origin_operation_id IS NOT NULL");
        db.execSQL("CREATE UNIQUE INDEX scan_request_unique ON scan_jobs(origin_type,request_id) WHERE request_id IS NOT NULL");
        db.execSQL("CREATE UNIQUE INDEX scan_one_worker ON scan_jobs(worker_slot) WHERE job_state IN (" + ACTIVE + ")");
        db.execSQL("CREATE TABLE scan_job_transitions(id INTEGER PRIMARY KEY AUTOINCREMENT,job_id TEXT NOT NULL,from_state TEXT,to_state TEXT NOT NULL,at INTEGER NOT NULL,reason TEXT NOT NULL)");
        db.execSQL("CREATE TABLE scan_recovery_evidence(id INTEGER PRIMARY KEY AUTOINCREMENT,job_id TEXT NOT NULL,at INTEGER NOT NULL,evidence_json TEXT,coverage_json TEXT,checkpoint_json TEXT)");
        db.execSQL("CREATE INDEX scan_job_created ON scan_jobs(created_at DESC,job_id)");
        db.execSQL("CREATE TRIGGER scan_job_identity BEFORE UPDATE OF job_id,origin_operation_id,request_id,origin_type,device_binding ON scan_jobs " +
            "BEGIN SELECT RAISE(ABORT,'Immutable scan identity'); END");
    }
    public static boolean terminal(State s) { return TERMINAL.contains(s); }
    public static boolean canTransition(State from, State to) {
        if (from == to) return true;
        if (terminal(from)) return false;
        if (to == State.FAILED || to == State.INTERRUPTED) return true;
        switch (from) {
            case QUEUED: return to==State.INITIALIZING || to==State.CANCELLED;
            case INITIALIZING: return to==State.RUNNING || to==State.PAUSING || to==State.FINALIZING;
            case RUNNING: return to==State.PAUSING || to==State.FINALIZING;
            case PAUSING: return to==State.PAUSED || to==State.FINALIZING;
            case PAUSED: return to==State.RESUMING || to==State.FINALIZING;
            case RESUMING: return to==State.RUNNING || to==State.INITIALIZING || to==State.FINALIZING;
            case INTERRUPTED: return to==State.RESUMING || to==State.CANCELLED;
            case FINALIZING: return to==State.COMPLETED || to==State.PARTIAL || to==State.CANCELLED;
            default: return false;
        }
    }
    public static final class Job {
        public final String id, operationId, requestId, origin, mode, configuration, cachePolicy, worker, deviceBinding;
        public final State state;
        public final long created, started, updated, heartbeat, completed, reportId;
        public final int recoveryAttempts;
        public final String phase, checkpoint, evidence, coverage, error;
        Job(Cursor c) {
            id=str(c,"job_id"); operationId=str(c,"origin_operation_id"); requestId=str(c,"request_id"); origin=str(c,"origin_type");
            mode=str(c,"scan_mode");configuration=str(c,"scan_configuration");cachePolicy=str(c,"cache_policy");worker=str(c,"worker_token");
            deviceBinding=str(c,"device_binding");state=State.valueOf(str(c,"job_state"));created=num(c,"created_at");started=num(c,"started_at");updated=num(c,"updated_at");
            heartbeat=num(c,"heartbeat_utc");completed=num(c,"completed_at");reportId=num(c,"report_id"); recoveryAttempts=(int)num(c,"recovery_attempts");
            phase=str(c,"processing_stage");checkpoint=str(c,"checkpoint_json"); evidence=str(c,"evidence_json");coverage=str(c,"coverage_json");error=str(c,"error_code");
        }
        public JSONObject json(long now) throws Exception {
            JSONObject point = checkpoint==null ? new JSONObject() : new JSONObject(checkpoint);
            long elapsed = started==0 ? 0 : Math.max(0,(completed==0?now:completed)-started);
            return new JSONObject().put("scan_job_id",id).put("origin_operation_id",nullable(operationId)).put("request_id",nullable(requestId))
                .put("origin_type",origin).put("scan_mode",mode).put("scan_configuration",new JSONObject(configuration)).put("cache_policy",cachePolicy)
                .put("state",state.name()).put("current_phase",nullable(phase)).put("progress",point)
                .put("progress_measurement_type",point.optString("measurement_type","UNAVAILABLE"))
                .put("heartbeat_timestamp_ms",heartbeat==0?JSONObject.NULL:heartbeat).put("elapsed_ms",elapsed)
                .put("stalled",state==State.RUNNING || state==State.INITIALIZING || state==State.FINALIZING ? now-heartbeat>120000 : false)
                .put("created_at",created).put("started_at",started==0?JSONObject.NULL:started).put("updated_at",updated)
                .put("completed_at",completed==0?JSONObject.NULL:completed).put("recovery_attempts",recoveryAttempts)
                .put("report_id",reportId==0?JSONObject.NULL:reportId).put("report_available",reportId>0).put("error_code",nullable(error))
                .put("schema_version",1);
        }
    }
    static Object nullable(String value) { return value==null ? JSONObject.NULL:value; }
    private static String str(Cursor c,String name){return c.getString(c.getColumnIndexOrThrow(name));}
    private static long num(Cursor c,String name){return c.getLong(c.getColumnIndexOrThrow(name));}
    private Job find(SQLiteDatabase db,String id) {
        try(Cursor c=db.query("scan_jobs",null,"job_id=?",new String[]{id},null,null,null)){return c.moveToFirst()?new Job(c):null;}
    }
    public Job get(String id) { Job j=find(helper.getReadableDatabase(),id); if(j==null)throw new IllegalArgumentException("SCAN_JOB_NOT_FOUND");return j; }
    public Job create(String origin,String operation,String request,String mode,String configuration,String policy) {
        return create(origin,operation,request,mode,configuration,policy,null);
    }
    public Job create(String origin,String operation,String request,String mode,String configuration,String policy,String binding) {
        if(!Arrays.asList("LOCAL","MCP","SCHEDULED").contains(origin))throw new IllegalArgumentException("Invalid origin");
        ScanConfiguration.parse(context,mode,configuration);
        if(!Arrays.asList("STANDARD","FRESH","ADAPTIVE").contains(policy))throw new IllegalArgumentException("Invalid cache policy");
        if(("MCP".equals(origin)) != (operation!=null))throw new IllegalArgumentException("Invalid operation origin");
        SQLiteDatabase db=helper.getWritableDatabase();db.beginTransaction();
        try {
            if(request!=null || operation!=null) {
                try(Cursor c=db.query("scan_jobs",null,"(origin_type=? AND request_id=?) OR (origin_operation_id IS NOT NULL AND origin_operation_id=?)",
                    new String[]{origin,request==null?"":request,operation==null?"":operation},null,null,null)) {
                    if(c.moveToFirst()) { Job old=new Job(c);
                        if(!Objects.equals(old.operationId,operation)||!Objects.equals(old.requestId,request)||!Objects.equals(old.deviceBinding,binding)||!old.mode.equals(mode)||!old.configuration.equals(configuration)||!old.cachePolicy.equals(policy))
                            throw new IllegalArgumentException("SCAN_REQUEST_CONFLICT");
                        db.setTransactionSuccessful();return old;
                    }
                }
            }
            long now=System.currentTimeMillis();String id=UUID.randomUUID().toString();ContentValues v=new ContentValues();
            v.put("job_id",id);v.put("origin_type",origin);v.put("device_binding",binding);v.put("origin_operation_id",operation);v.put("request_id",request);
            v.put("scan_mode",mode);v.put("scan_configuration",configuration);v.put("cache_policy",policy);v.put("job_state","QUEUED");
            v.put("created_at",now);v.put("updated_at",now);db.insertOrThrow("scan_jobs",null,v);record(db,id,null,State.QUEUED,now,"Durably accepted");
            Job result=find(db,id);db.setTransactionSuccessful();return result;
        } finally {db.endTransaction();}
    }
    private static void record(SQLiteDatabase db,String id,State from,State to,long now,String reason) {
        ContentValues v=new ContentValues();v.put("job_id",id);v.put("from_state",from==null?null:from.name());v.put("to_state",to.name());v.put("at",now);v.put("reason",reason);db.insertOrThrow("scan_job_transitions",null,v);
    }
    private Job change(SQLiteDatabase db,Job old,State to,String reason) {
        if(old.state==to)return old;
        if(!canTransition(old.state,to))throw new IllegalStateException("INVALID_SCAN_TRANSITION");
        long now=System.currentTimeMillis();ContentValues v=new ContentValues();v.put("job_state",to.name());v.put("updated_at",now);
        if(terminal(to))v.put("completed_at",now);
        if(to==State.INTERRUPTED || terminal(to))v.putNull("worker_token");
        if(db.update("scan_jobs",v,"job_id=? AND job_state=?",new String[]{old.id,old.state.name()})!=1)throw new IllegalStateException("SCAN_STATE_CONFLICT");
        record(db,old.id,old.state,to,now,reason);return find(db,old.id);
    }
    public Job transition(String id,State to,String reason) {
        // Execution owns final states; controls cannot fabricate successful completion.
        if(to==State.COMPLETED || to==State.PARTIAL)throw new IllegalArgumentException("Finalization required");
        SQLiteDatabase db=helper.getWritableDatabase();db.beginTransaction();try {Job j=change(db,get(id),to,reason);db.setTransactionSuccessful();return j;}finally{db.endTransaction();}
    }
    public boolean claim(String id) {
        SQLiteDatabase db=helper.getWritableDatabase();db.beginTransaction();try {
            Job j=get(id);if(j.state!=State.QUEUED && !(j.state==State.RESUMING && j.worker==null))return false;
            try(Cursor c=db.rawQuery("SELECT job_id FROM scan_jobs WHERE job_state IN ("+ACTIVE+") AND job_id<>? LIMIT 1",new String[]{id})){if(c.moveToFirst())return false;}
            change(db,j,State.INITIALIZING,"Worker claimed");ContentValues v=new ContentValues();v.put("worker_token",PROCESS);
            long now=System.currentTimeMillis();v.put("heartbeat_utc",now);v.put("started_at",j.started==0?now:j.started);v.put("updated_at",now);
            if(j.state==State.RESUMING)v.put("recovery_attempts",j.recoveryAttempts+1);
            db.update("scan_jobs",v,"job_id=?",new String[]{id});db.setTransactionSuccessful();return true;
        }finally{db.endTransaction();}
    }
    public void checkpoint(String id,String phase,JSONObject counters,String evidence,String coverage) {
        SQLiteDatabase db=helper.getWritableDatabase();ContentValues v=new ContentValues();long now=System.currentTimeMillis();
        v.put("processing_stage",phase);v.put("checkpoint_json",counters.toString());v.put("heartbeat_utc",now);v.put("updated_at",now);
        if(evidence!=null)v.put("evidence_json",evidence);if(coverage!=null)v.put("coverage_json",coverage);
        if(db.update("scan_jobs",v,"job_id=? AND worker_token=? AND job_state IN ("+ACTIVE+")",new String[]{id,PROCESS})!=1)throw new IllegalStateException("SCAN_WORKER_LOST");
    }
    public long finalizeReport(String id,ScanReportEntry report,State terminal) {
        if(terminal!=State.COMPLETED && terminal!=State.PARTIAL && terminal!=State.CANCELLED)throw new IllegalArgumentException("Invalid final outcome");
        synchronized(helper) {
        SQLiteDatabase db=helper.getWritableDatabase();db.beginTransaction();try {
            Job j=get(id);if(terminal(j.state)&&j.reportId>0)return j.reportId;
            if(j.state!=State.FINALIZING || !PROCESS.equals(j.worker))throw new IllegalStateException("Not finalizing worker");
            report.scanJobId=j.id;report.originOperationId=j.operationId;report.originType=j.origin;report.runId=j.id;
            long reportId=helper.insertReport(report);ContentValues v=new ContentValues();v.put("report_id",reportId);db.update("scan_jobs",v,"job_id=?",new String[]{id});
            change(db,get(id),terminal,"Report and association committed");db.setTransactionSuccessful();return reportId;
        }finally{db.endTransaction();}
        }
    }
    public void fail(String id,String code) {
        SQLiteDatabase db=helper.getWritableDatabase();db.beginTransaction();try {
            Job j=get(id);if(terminal(j.state))return;ContentValues v=new ContentValues();v.put("error_code",code);v.put("error_detail","Scan could not complete; retained checkpoint available");
            db.update("scan_jobs",v,"job_id=?",new String[]{id});change(db,j,State.FAILED,"Execution or persistence failed");db.setTransactionSuccessful();
        }finally{db.endTransaction();}
    }
    public List<Job> list(int limit,int offset) {
        if(limit<1||limit>20||offset<0||offset>100000)throw new IllegalArgumentException("Invalid page");
        List<Job> rows=new ArrayList<>();try(Cursor c=helper.getReadableDatabase().query("scan_jobs",null,null,null,null,null,"created_at DESC,job_id",offset+","+limit)){while(c.moveToNext())rows.add(new Job(c));}return rows;
    }
    public List<Job> listForBinding(int limit,int offset,String binding) {
        if(limit<1||limit>20||offset<0||offset>100000)throw new IllegalArgumentException("Invalid page");
        List<Job> rows=new ArrayList<>();
        try(Cursor c=helper.getReadableDatabase().query("scan_jobs",null,"origin_type<>'MCP' OR device_binding=?",
                new String[]{binding==null?"":binding},null,null,"created_at DESC,job_id",offset+","+limit)){
            while(c.moveToNext())rows.add(new Job(c));
        }
        return rows;
    }
    public Job active() {
        try(Cursor c=helper.getReadableDatabase().rawQuery("SELECT * FROM scan_jobs WHERE job_state IN ("+ACTIVE+",'QUEUED','INTERRUPTED') ORDER BY CASE WHEN job_state='QUEUED' THEN 1 WHEN job_state='INTERRUPTED' THEN 2 ELSE 0 END,created_at LIMIT 1",null)){return c.moveToFirst()?new Job(c):null;}
    }
    public void recoverAbandoned() {
        SQLiteDatabase db=helper.getWritableDatabase();db.beginTransaction();try {
            List<Job> abandoned=new ArrayList<>();try(Cursor c=db.rawQuery("SELECT * FROM scan_jobs WHERE job_state IN ("+ACTIVE+") AND (worker_token IS NULL OR worker_token<>?)",new String[]{PROCESS})){while(c.moveToNext())abandoned.add(new Job(c));}
            for(Job j:abandoned) {
                ContentValues snapshot=new ContentValues();snapshot.put("job_id",j.id);snapshot.put("at",System.currentTimeMillis());snapshot.put("evidence_json",j.evidence);snapshot.put("coverage_json",j.coverage);snapshot.put("checkpoint_json",j.checkpoint);
                db.insertOrThrow("scan_recovery_evidence",null,snapshot);
                change(db,j,State.INTERRUPTED,"Process changed; resume restarts inspection with retained prior checkpoint");
            }
            db.setTransactionSuccessful();
        }finally{db.endTransaction();}
    }
    public Job control(String id,String command) {
        Job j=get(id);
        switch(command) {
            case "PAUSE": if(j.state==State.PAUSED||j.state==State.PAUSING)return j;return transition(id,State.PAUSING,"Pause requested");
            case "RESUME": if(j.state==State.RUNNING||j.state==State.RESUMING||j.state==State.QUEUED)return j;return transition(id,State.RESUMING,"Resume requested");
            case "CANCEL": if(j.state==State.CANCELLED)return j;if(j.state==State.FINALIZING)throw new IllegalStateException("Finalization already committing");if(terminal(j.state))throw new IllegalStateException("Terminal scan");
                if(j.worker==null)return transition(id,State.CANCELLED,"Cancelled before execution");
                // Cancellation is a request until worker acknowledges its safe checkpoint.
                SQLiteDatabase db=helper.getWritableDatabase();ContentValues v=new ContentValues();v.put("error_code","CANCEL_REQUESTED");v.put("updated_at",System.currentTimeMillis());
                db.update("scan_jobs",v,"job_id=?",new String[]{id});return get(id);
            default:throw new IllegalArgumentException("Invalid control");
        }
    }
}
