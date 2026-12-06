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
import com.kotsafe.security.model.BackendProvider;
import com.kotsafe.security.model.GeofenceAccessPolicy;
import com.kotsafe.security.model.backend.BackendProviderFactory;
import com.kotsafe.security.model.backend.CustomHttpProvider;

import java.util.List;

/**
 * Sentinel managing multi-node heartbeat, country affinity, and cross-region
 * failover interlock.
 * When an active exit node fails:
 * - Engages fail-closed Kill-Switch so apps never leak direct carrier/roaming
 * IP or location.
 * - Suggests another saved working exit node (preferring the same country ID as
 * the previous
 * working exit node first, then falling back to a cross-region saved node) via
 * a high-priority
 * notification with a small "Replace" action button so the user stays in
 * control.
 */
public final class CrossRegionInterlockSentinel {
    private static final String TAG = "CrossRegionInterlock";
    private static final String NOTIF_CHANNEL_INTERLOCK = "kotsafe_p2p_interlock";
    public static final int NOTIF_ID_INTERLOCK = 9021;

    private static final String PREF_LAST_WORKING_PROFILE_ID = "p2p_last_working_profile_id";
    private static final String PREF_LAST_WORKING_COUNTRY = "p2p_last_working_country_code";
    private static final long ALERT_DEBOUNCE_MS = 15_000L;

    private static long sLastAlertTimeMs = 0L;
    private static String sLastAlertProfileId = "";
    private static boolean sWaitAcknowledgedForOutage = false;

    public static final String ACTION_SWITCH_REGION = "com.kotsafe.security.p2p.ACTION_SWITCH_REGION";
    public static final String ACTION_WAIT_REGION = "com.kotsafe.security.p2p.ACTION_WAIT_REGION";
    public static final String EXTRA_TARGET_PROFILE_ID = "target_profile_id";

    public static final class ReplacementSuggestion {
        @Nullable
        public final GatewayProfile suggestedProfile;
        public final boolean sameCountry;
        @NonNull
        public final String referenceCountryCode;

        public ReplacementSuggestion(@Nullable GatewayProfile suggestedProfile,
                boolean sameCountry,
                @NonNull String referenceCountryCode) {
            this.suggestedProfile = suggestedProfile;
            this.sameCountry = sameCountry;
            this.referenceCountryCode = referenceCountryCode;
        }
    }

    public interface InterlockListener {
        void onIntraCountryFailover(@NonNull GatewayProfile oldProfile, @NonNull GatewayProfile newProfile);

        void onCrossRegionPromptRequired(@NonNull GatewayProfile failedProfile, @NonNull GatewayProfile backupProfile);

        void onAllNodesExhausted(@NonNull GatewayProfile failedProfile);
    }

    private CrossRegionInterlockSentinel() {
    }

    /**
     * Records the active Exit Node profile and its country when connectivity is
     * confirmed healthy.
     */
    public static synchronized void recordWorkingProfile(@NonNull Context context, @Nullable GatewayProfile profile) {
        if (profile == null)
            return;
        String cc = resolveCountryCode(profile);
        PreferenceManager.getDefaultSharedPreferences(context)
                .edit()
                .putString(PREF_LAST_WORKING_PROFILE_ID, profile.id != null ? profile.id : "")
                .putString(PREF_LAST_WORKING_COUNTRY, cc)
                .apply();
    }

    /**
     * Called when the active Exit Node recovers online or a new Exit Node succeeds.
     */
    public static synchronized void onHostRecovered(@NonNull Context context) {
        sWaitAcknowledgedForOutage = false;
        sLastAlertProfileId = "";
        sLastAlertTimeMs = 0L;
        GatewayProfile active = GatewayProfileManager.getActiveProfile(context);
        if (active != null) {
            recordWorkingProfile(context, active);
        }
        dismissNotification(context);
    }

    public interface NodeReachabilityProbe {
        /**
         * @return Boolean.TRUE if online, Boolean.FALSE if explicitly offline, or null
         *         if unknown/timeout.
         */
        @Nullable
        Boolean checkHostOnline(@NonNull Context context, @NonNull GatewayProfile candidate);
    }

    private static volatile NodeReachabilityProbe sProbeOverride = null;

    @androidx.annotation.VisibleForTesting
    static void setNodeReachabilityProbeForTest(@Nullable NodeReachabilityProbe probe) {
        sProbeOverride = probe;
    }

    /**
     * Resolves the best saved replacement Exit Node, prioritizing a saved node
     * matching
     * the failed/previous working Exit Node's country code first, and preferring
     * candidates
     * verified online via live relay probe before falling back to priority order.
     */
    @NonNull
    public static ReplacementSuggestion resolveSuggestedReplacement(@NonNull Context context,
            @NonNull GatewayProfile failedProfile) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        String refCountry = resolveCountryCode(failedProfile);
        String lastWorkingCountry = prefs.getString(PREF_LAST_WORKING_COUNTRY, "");
        if (refCountry.isEmpty() && lastWorkingCountry != null && !lastWorkingCountry.trim().isEmpty()) {
            refCountry = lastWorkingCountry.trim().toUpperCase();
        }
        if (refCountry.isEmpty()) {
            refCountry = GatewayProfileManager.autoDetectCountry(failedProfile.name);
        }

        GatewayProfile refProfile = new GatewayProfile(
                failedProfile.id,
                failedProfile.name,
                failedProfile.pairingBundle,
                failedProfile.token,
                failedProfile.lastUsed,
                failedProfile.exitIp,
                refCountry,
                failedProfile.priority);

        List<GatewayProfile> sameCountryPool = GatewayProfileManager.getFailoverCandidates(context, refProfile, true);
        if (!sameCountryPool.isEmpty()) {
            GatewayProfile chosen = selectBestReachableCandidate(context, sameCountryPool);
            return new ReplacementSuggestion(chosen, true, refCountry);
        }

        List<GatewayProfile> crossRegionPool = GatewayProfileManager.getCrossRegionBackups(context, refProfile);
        if (crossRegionPool.isEmpty()) {
            crossRegionPool = GatewayProfileManager.getFailoverCandidates(context, refProfile, false);
        }
        GatewayProfile chosenCross = crossRegionPool.isEmpty() ? null
                : selectBestReachableCandidate(context, crossRegionPool);
        return new ReplacementSuggestion(chosenCross, false, refCountry);
    }

    @NonNull
    private static GatewayProfile selectBestReachableCandidate(@NonNull Context context,
            @NonNull List<GatewayProfile> pool) {
        if (pool.size() == 1)
            return pool.get(0);
        NodeReachabilityProbe probe = sProbeOverride;
        boolean onMainThread = android.os.Looper.getMainLooper().isCurrentThread();
        if (probe == null && onMainThread) {
            // Never perform blocking network I/O on Android's UI thread
            return pool.get(0);
        }

        GatewayProfile firstNonOffline = null;
        int checked = 0;
        for (GatewayProfile candidate : pool) {
            if (checked >= 4)
                break; // Bound probe time cleanly
            checked++;
            Boolean online = (probe != null)
                    ? probe.checkHostOnline(context, candidate)
                    : probeRelayCandidateOnline(candidate);
            if (Boolean.TRUE.equals(online)) {
                return candidate;
            }
            if (online == null && firstNonOffline == null) {
                firstNonOffline = candidate;
            }
        }
        return (firstNonOffline != null) ? firstNonOffline : pool.get(0);
    }

    @Nullable
    private static Boolean probeRelayCandidateOnline(@NonNull GatewayProfile candidate) {
        java.net.HttpURLConnection conn = null;
        try {
            if (candidate.pairingBundle == null || candidate.pairingBundle.isEmpty())
                return null;
            SecurePairingBundle parsed = SecurePairingBundle.parse(candidate.pairingBundle);
            if (parsed == null || parsed.controlUrl == null || parsed.controlUrl.isEmpty()
                    || parsed.room == null || parsed.room.isEmpty()) {
                return null;
            }
            String base = parsed.controlUrl;
            while (base.endsWith("/"))
                base = base.substring(0, base.length() - 1);
            java.net.URL url = new java.net.URL(base + "/v1/pairings/" + parsed.room + "/status");
            conn = (java.net.HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(1200);
            conn.setReadTimeout(1200);
            int code = conn.getResponseCode();
            if (code == 200) {
                java.io.BufferedReader br = new java.io.BufferedReader(
                        new java.io.InputStreamReader(conn.getInputStream(), java.nio.charset.StandardCharsets.UTF_8));
                StringBuilder sb = new StringBuilder();
                String line;
                while ((line = br.readLine()) != null)
                    sb.append(line);
                org.json.JSONObject json = new org.json.JSONObject(sb.toString());
                if (json.has("hostOnline"))
                    return json.optBoolean("hostOnline");
                if (json.has("online"))
                    return json.optBoolean("online");
            }
        } catch (Exception ignored) {
        } finally {
            if (conn != null) {
                try {
                    conn.disconnect();
                } catch (Exception ignored) {
                }
            }
        }
        return null;
    }

    /**
     * Handles an active node failure event.
     * Never exposes the real device IP or disconnects VPN/SOCKS5 protection
     * silently.
     */
    public static synchronized void handleNodeFailure(@NonNull Context context, @Nullable InterlockListener listener) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        GatewayProfile activeProfile = GatewayProfileManager.getActiveProfile(context);
        if (activeProfile == null)
            return;

        // Enforce Kill-Switch to block unencrypted direct traffic / IP & location leaks
        prefs.edit().putBoolean(GatewayPreferenceKeys.KILL_SWITCH, true).apply();

        long now = System.currentTimeMillis();
        String profileId = activeProfile.id != null ? activeProfile.id : "";
        boolean sameOutageDebounced = profileId.equals(sLastAlertProfileId)
                && (sWaitAcknowledgedForOutage || (now - sLastAlertTimeMs) < ALERT_DEBOUNCE_MS);
        if (sameOutageDebounced && listener == null) {
            return;
        }
        sLastAlertProfileId = profileId;
        sLastAlertTimeMs = now;
        sWaitAcknowledgedForOutage = false;

        ReplacementSuggestion suggestion = resolveSuggestedReplacement(context, activeProfile);
        if (suggestion.suggestedProfile != null) {
            Log.i(TAG, "Exit node " + activeProfile.name + " (" + suggestion.referenceCountryCode
                    + ") offline — suggesting replacement " + suggestion.suggestedProfile.name
                    + " (sameCountry=" + suggestion.sameCountry + ")");
            showReplacementSuggestionNotification(context, activeProfile, suggestion.suggestedProfile,
                    suggestion.sameCountry, suggestion.referenceCountryCode);
            if (listener != null) {
                if (suggestion.sameCountry) {
                    listener.onIntraCountryFailover(activeProfile, suggestion.suggestedProfile);
                } else {
                    listener.onCrossRegionPromptRequired(activeProfile, suggestion.suggestedProfile);
                }
            }
            return;
        }

        Log.w(TAG, "No backup exit node available. Kill-switch blocking traffic for country "
                + suggestion.referenceCountryCode);
        showNoBackupBlockedNotification(context, activeProfile, suggestion.referenceCountryCode);
        if (listener != null) {
            listener.onAllNodesExhausted(activeProfile);
        }
    }

    /**
     * Handles user tapping "Wait (Stay Protected)" on the outage alert:
     * keeps Kill-Switch and CLIENT_ENABLED intact while suppressing repeat popups
     * for this outage.
     */
    public static synchronized void onUserWaitSelected(@NonNull Context context) {
        sWaitAcknowledgedForOutage = true;
        dismissNotification(context);
    }

    /**
     * Executes user-confirmed switch ("Replace") to a suggested saved Exit Node.
     */
    public static void executeCrossRegionSwitch(@NonNull Context context, @NonNull String targetProfileId) {
        for (GatewayProfile p : GatewayProfileManager.getProfiles(context)) {
            if (p.id.equals(targetProfileId)) {
                String cc = resolveCountryCode(p);
                if (GeofenceAccessPolicy.isCountryRestricted(cc)) {
                    Log.e(TAG, "Cannot switch to restricted country " + cc);
                    return;
                }
                GatewayProfileManager.setActiveProfile(context, p);
                SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
                prefs.edit().putBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, true).apply();

                synchronized (CrossRegionInterlockSentinel.class) {
                    sWaitAcknowledgedForOutage = false;
                    sLastAlertProfileId = "";
                    sLastAlertTimeMs = 0L;
                }
                recordWorkingProfile(context, p);
                GatewayTelemetry.getInstance().resetHostGraceForSwitch();
                if (p.exitIp != null && !p.exitIp.trim().isEmpty()) {
                    GatewayTelemetry.getInstance().setExitNodeIp(p.exitIp.trim());
                }
                dismissNotification(context);

                CaptureService vpn = CaptureService.getInstance();
                if (vpn != null) {
                    vpn.resetNetworkFlows();
                    vpn.restoreStatusNotification();
                }

                final int livePort = (vpn != null && vpn.getSocks5ProxyPort() > 0)
                        ? vpn.getSocks5ProxyPort()
                        : 8095;
                final String newToken = p.token;
                new Thread(() -> {
                    try {
                        CustomHttpProvider.resetAllConnections();
                        CustomHttpProvider.ensureCipherConfigured(context);
                        BackendProvider provider = BackendProviderFactory.getConfigured(context);
                        if (provider != null && newToken != null && !newToken.isEmpty()) {
                            provider.startRelayLoopback(newToken, livePort);
                            provider.reconnectTunnel(newToken);
                        }
                    } catch (Throwable t) {
                        Log.w(TAG, "Replacement exit node reconnect error: " + t.getMessage());
                    }
                }, "KotSafe-ReplaceExitNode").start();

                Log.i(TAG, "Exit node replaced: now routed through " + p.name + " (" + cc + ")");
                break;
            }
        }
    }

    private static String resolveCountryCode(@Nullable GatewayProfile profile) {
        if (profile == null)
            return "";
        if (profile.countryCode != null && !profile.countryCode.trim().isEmpty()) {
            return profile.countryCode.trim().toUpperCase();
        }
        return "";
    }

    private static void ensureInterlockChannel(@NonNull NotificationManager nm) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    NOTIF_CHANNEL_INTERLOCK,
                    "P2P Exit Node Failover Sentinel",
                    NotificationManager.IMPORTANCE_HIGH);
            channel.setDescription(
                    "High-priority alerts when your active Exit Node stops working and replacement or protection actions are available");
            nm.createNotificationChannel(channel);
        }
    }

    private static void showReplacementSuggestionNotification(@NonNull Context context,
            @NonNull GatewayProfile failedProfile,
            @NonNull GatewayProfile backupProfile,
            boolean sameCountry,
            @NonNull String failedCountryCode) {
        NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null)
            return;
        ensureInterlockChannel(nm);

        String backupCc = resolveCountryCode(backupProfile);
        if (backupCc.isEmpty())
            backupCc = GatewayProfileManager.autoDetectCountry(backupProfile.name);
        String backupFlag = GeofenceAccessPolicy.getCountryEmoji(backupCc);
        String failedCountry = GeofenceAccessPolicy.getCountryDisplayName(
                failedCountryCode.isEmpty() ? GatewayProfileManager.autoDetectCountry(failedProfile.name)
                        : failedCountryCode);
        String backupCountry = GeofenceAccessPolicy.getCountryDisplayName(backupCc);

        String title = "⚠️ " + failedCountry + " Exit Node Offline";
        String message = sameCountry
                ? "Traffic paused (IP protected). Same-country saved node ready: " + backupFlag + " "
                        + backupProfile.name + " (" + backupCountry + "). Tap Replace to switch."
                : "Traffic paused (IP protected). Saved backup ready: " + backupFlag + " "
                        + backupProfile.name + " (" + backupCountry + "). Tap Replace to switch.";

        Intent hubIntent = new Intent(context, P2PHubActivity.class);
        PendingIntent contentIntent = PendingIntent.getActivity(context, 0, hubIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        // Action 1: Small "Replace" button to switch to suggested saved node
        Intent switchIntent = new Intent(context, com.kotsafe.security.ActionReceiver.class);
        switchIntent.setAction(ACTION_SWITCH_REGION);
        switchIntent.putExtra(EXTRA_TARGET_PROFILE_ID, backupProfile.id);
        PendingIntent switchPending = PendingIntent.getBroadcast(context, 1, switchIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        // Action 2: Keep Kill-Switch active without exposing real IP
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
                .addAction(R.drawable.ic_shield, "Replace", switchPending)
                .addAction(R.drawable.ic_shield, "Wait (" + backupFlag + " Protected)", waitPending);

        nm.notify(NOTIF_ID_INTERLOCK, builder.build());
    }

    private static void showNoBackupBlockedNotification(@NonNull Context context,
            @NonNull GatewayProfile failedProfile,
            @NonNull String failedCountryCode) {
        NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null)
            return;
        ensureInterlockChannel(nm);

        String failedCountry = GeofenceAccessPolicy.getCountryDisplayName(
                failedCountryCode.isEmpty() ? GatewayProfileManager.autoDetectCountry(failedProfile.name)
                        : failedCountryCode);

        String title = "⚠️ " + failedCountry + " Exit Node Offline · Traffic Blocked";
        String message = failedProfile.name + " is unreachable and no backup exit node is saved. "
                + "Kill-Switch is blocking direct traffic so your real IP & location stay hidden. Tap to open P2P Hub.";

        Intent hubIntent = new Intent(context, P2PHubActivity.class);
        PendingIntent contentIntent = PendingIntent.getActivity(context, 0, hubIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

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
                .addAction(R.drawable.ic_shield, "Stay Blocked", waitPending);

        nm.notify(NOTIF_ID_INTERLOCK, builder.build());
    }

    @androidx.annotation.VisibleForTesting
    static synchronized void resetAlertStateForTest() {
        sLastAlertTimeMs = 0L;
        sLastAlertProfileId = "";
        sWaitAcknowledgedForOutage = false;
    }

    public static void dismissNotification(@NonNull Context context) {
        NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) {
            nm.cancel(NOTIF_ID_INTERLOCK);
        }
    }
}
