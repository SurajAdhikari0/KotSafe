/*
 * KotSafe - P2P Multi-Node Failover & Smart Cross-Region Interlock Sentinel
 * Copyright 2026 - KotSafe Cyber Security Project
 */

package com.kotsafe.security.p2p;

import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.app.NotificationCompat;
import androidx.preference.PreferenceManager;

import com.kotsafe.security.CaptureService;
import com.kotsafe.security.Log;
import com.kotsafe.security.R;
import com.kotsafe.security.activities.P2PHubActivity;
import com.kotsafe.security.model.GeofenceAccessPolicy;

/**
 * Sentinel managing multi-node heartbeat, country affinity, and cross-region failover interlock.
 * When an active exit node fails:
 * - If intra-country backup is available: fails over seamlessly without IP leaks.
 * - If no intra-country backup exists: activates VPN Kill-Switch and fires high-priority
 *   heads-up alert asking the user to confirm cross-region switch or stay protected.
 */
public final class CrossRegionInterlockSentinel {
    private static final String TAG = "CrossRegionInterlock";
    private static final String NOTIF_CHANNEL_INTERLOCK = "kotsafe_p2p_interlock";
    private static final int NOTIF_ID_INTERLOCK = 9021;

    public static final String ACTION_SWITCH_REGION = "com.kotsafe.security.p2p.ACTION_SWITCH_REGION";
    public static final String ACTION_WAIT_REGION = "com.kotsafe.security.p2p.ACTION_WAIT_REGION";
    public static final String EXTRA_TARGET_PROFILE_ID = "target_profile_id";

    public interface InterlockListener {
        void onIntraCountryFailover(@NonNull GatewayProfile oldProfile, @NonNull GatewayProfile newProfile);
        void onCrossRegionPromptRequired(@NonNull GatewayProfile failedProfile, @NonNull GatewayProfile backupProfile);
        void onAllNodesExhausted(@NonNull GatewayProfile failedProfile);
    }

    private CrossRegionInterlockSentinel() {}

    /**
     * Handles an active node failure event.
     */
    public static void handleNodeFailure(@NonNull Context context, @Nullable InterlockListener listener) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        GatewayProfile activeProfile = GatewayProfileManager.getActiveProfile(context);
        if (activeProfile == null) return;

        boolean strictCountryLock = prefs.getBoolean(GatewayPreferenceKeys.PREF_STRICT_COUNTRY_LOCK, true);

        // 1. Check for Intra-Country Failover Candidate
        GatewayProfile candidate = GatewayProfileManager.getFailoverCandidate(context, activeProfile, strictCountryLock);
        if (candidate != null) {
            Log.i(TAG, "Executing seamless intra-country failover from " + activeProfile.name + " to " + candidate.name);
            GatewayProfileManager.setActiveProfile(context, candidate);
            if (listener != null) {
                listener.onIntraCountryFailover(activeProfile, candidate);
            }
            return;
        }

        // 2. No intra-country candidate available. Enforce Kill-Switch to block unencrypted leaks
        prefs.edit().putBoolean(GatewayPreferenceKeys.KILL_SWITCH, true).apply();
        Log.w(TAG, "No intra-country backup available. Kill-switch engaged for country " + activeProfile.countryCode);

        // 3. Inspect if cross-region backup exists
        GatewayProfile crossBackup = GatewayProfileManager.getCrossRegionBackup(context, activeProfile);
        if (crossBackup != null) {
            showCrossRegionInterlockNotification(context, activeProfile, crossBackup);
            if (listener != null) {
                listener.onCrossRegionPromptRequired(activeProfile, crossBackup);
            }
        } else {
            if (listener != null) {
                listener.onAllNodesExhausted(activeProfile);
            }
        }
    }

    /**
     * Executes approved cross-region switch.
     */
    public static void executeCrossRegionSwitch(@NonNull Context context, @NonNull String targetProfileId) {
        for (GatewayProfile p : GatewayProfileManager.getProfiles(context)) {
            if (p.id.equals(targetProfileId)) {
                if (GeofenceAccessPolicy.isCountryRestricted(p.countryCode)) {
                    Log.e(TAG, "Cannot switch to restricted country " + p.countryCode);
                    return;
                }
                GatewayProfileManager.setActiveProfile(context, p);
                // Reset kill-switch and restart client tunnel
                SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
                prefs.edit().putBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, true).apply();
                dismissNotification(context);
                Log.i(TAG, "Cross-region switch executed: now routed through " + p.name + " (" + p.countryCode + ")");
                break;
            }
        }
    }

    private static void showCrossRegionInterlockNotification(@NonNull Context context,
                                                            @NonNull GatewayProfile failedProfile,
                                                            @NonNull GatewayProfile backupProfile) {
        NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    NOTIF_CHANNEL_INTERLOCK,
                    "P2P Cross-Region Failover Sentinel",
                    NotificationManager.IMPORTANCE_HIGH
            );
            channel.setDescription("Critical notifications when primary exit node fails and cross-region node is ready");
            nm.createNotificationChannel(channel);
        }

        String failedFlag = GeofenceAccessPolicy.getCountryEmoji(failedProfile.countryCode);
        String backupFlag = GeofenceAccessPolicy.getCountryEmoji(backupProfile.countryCode);
        String failedCountry = GeofenceAccessPolicy.getCountryDisplayName(failedProfile.countryCode);
        String backupCountry = GeofenceAccessPolicy.getCountryDisplayName(backupProfile.countryCode);

        String title = "⚠️ " + failedCountry + " Exit Node Offline";
        String message = backupCountry + " Backup Node (" + backupProfile.name + ") is available. Switch to "
                + backupCountry + " IP or Keep Protected Wait?";

        // Intent to open P2P Hub
        Intent hubIntent = new Intent(context, P2PHubActivity.class);
        PendingIntent contentIntent = PendingIntent.getActivity(context, 0, hubIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        // Action 1: Switch Region
        Intent switchIntent = new Intent(context, com.kotsafe.security.ActionReceiver.class);
        switchIntent.setAction(ACTION_SWITCH_REGION);
        switchIntent.putExtra(EXTRA_TARGET_PROFILE_ID, backupProfile.id);
        PendingIntent switchPending = PendingIntent.getBroadcast(context, 1, switchIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        // Action 2: Wait / Keep Kill-Switch
        Intent waitIntent = new Intent(context, com.kotsafe.security.ActionReceiver.class);
        waitIntent.setAction(ACTION_WAIT_REGION);
        PendingIntent waitPending = PendingIntent.getBroadcast(context, 2, waitIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        NotificationCompat.Builder builder = new NotificationCompat.Builder(context, NOTIF_CHANNEL_INTERLOCK)
                .setSmallIcon(R.drawable.ic_shield)
                .setContentTitle(title)
                .setContentText(message)
                .setStyle(new NotificationCompat.BigTextStyle().bigText(message))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setCategory(NotificationCompat.CATEGORY_ALARM)
                .setAutoCancel(false)
                .setOngoing(true)
                .setContentIntent(contentIntent)
                .addAction(R.drawable.ic_shield, "Switch to " + backupFlag + " " + backupProfile.countryCode, switchPending)
                .addAction(R.drawable.ic_shield, "Stay Disconnected / Wait", waitPending);

        nm.notify(NOTIF_ID_INTERLOCK, builder.build());
    }

    public static void dismissNotification(@NonNull Context context) {
        NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) {
            nm.cancel(NOTIF_ID_INTERLOCK);
        }
    }
}
