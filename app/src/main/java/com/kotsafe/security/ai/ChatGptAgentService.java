package com.kotsafe.security.ai;

import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import androidx.core.app.NotificationCompat;
import com.kotsafe.security.R;
import com.kotsafe.security.activities.prefs.SettingsActivity;

/** Explicitly paired device link, visible to the user and stopped on disconnect. */
public class ChatGptAgentService extends Service {
    private static final String CHANNEL = "chatgpt_device_link";
    private static final int NOTIFICATION_ID = 7420;

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        try {
        if (!new ChatGptDeviceSession(this).isPaired()) { stopSelf(); return START_NOT_STICKY; }
        NotificationManager manager = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= 26) manager.createNotificationChannel(new NotificationChannel(
                CHANNEL, getString(R.string.chatgpt_link_notification), NotificationManager.IMPORTANCE_LOW));
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, SettingsActivity.class),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        android.app.Notification notification = new NotificationCompat.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_pref_ai_engine).setContentTitle(getString(R.string.chatgpt_link_notification))
                .setContentText(getString(R.string.chatgpt_link_notification_summary))
                .setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true).build();
        if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        else startForeground(NOTIFICATION_ID, notification);
        ChatGptDeviceAgent.startBackground(this);
        return START_NOT_STICKY;
        } catch (RuntimeException unavailable) {
            // Device-link failure must never crash the app's existing protection services.
            stopSelf();
            return START_NOT_STICKY;
        }
    }

    @Override public void onDestroy() { ChatGptDeviceAgent.stopBackground(); super.onDestroy(); }
    @Override public IBinder onBind(Intent intent) { return null; }
}
