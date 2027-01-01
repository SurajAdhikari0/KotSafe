package com.kotsafe.security.model;

import android.content.Context;
import androidx.annotation.NonNull;
import androidx.work.*;
import com.kotsafe.security.services.AntivirusScanService;
import java.util.concurrent.TimeUnit;

/** Durable delivery only; scans run in their foreground service, outside this worker's deadline. */
public final class ScanDispatchWorker extends Worker {
    public ScanDispatchWorker(@NonNull Context context,@NonNull WorkerParameters params){super(context,params);}
    public static void enqueue(Context context,String jobId) {
        OneTimeWorkRequest work=new OneTimeWorkRequest.Builder(ScanDispatchWorker.class)
            .setInputData(new Data.Builder().putString("scan_job_id",jobId).build())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL,10,TimeUnit.SECONDS).build();
        WorkManager.getInstance(context).enqueueUniqueWork("scan-delivery-"+jobId,ExistingWorkPolicy.KEEP,work);
    }
    @NonNull @Override public Result doWork() {
        String id=getInputData().getString("scan_job_id");if(id==null)return Result.failure();
        ScanJobRepository repository=new ScanJobRepository(getApplicationContext());
        ScanJobRepository.Job job=repository.get(id);
        if(job.state!=ScanJobRepository.State.QUEUED && !(job.state==ScanJobRepository.State.RESUMING&&job.worker==null))return Result.success();
        ScanJobRepository.Job active=repository.active();if(active!=null&&!id.equals(active.id)&&active.state!=ScanJobRepository.State.QUEUED)return Result.retry();
        try {AntivirusScanService.startJob(getApplicationContext(),id);return Result.success();}
        catch(RuntimeException restricted){repository.transition(id,ScanJobRepository.State.INTERRUPTED,"Android denied background foreground-service start; open app and resume");return Result.success();}
    }
}
