package com.kotsafe.security.model;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.preference.PreferenceManager;

import com.kotsafe.security.CaptureService;
import com.kotsafe.security.Log;
import com.kotsafe.security.p2p.GatewayPreferenceKeys;
import com.kotsafe.security.p2p.GatewayProfile;
import com.kotsafe.security.p2p.GatewayProfileManager;
import com.kotsafe.security.p2p.GatewayTelemetry;

/**
 * 1-Tap Travel / High-Risk Security Profile (Phase 3).
 *
 * Activates layered travel protection on untrusted Wi-Fi and cellular roaming:
 * - Fail-closed P2P Exit Node Kill-Switch (blocks leaks if exit node drops)
 * - Native C Strict Direct-IP (No-DNS) Blocking
 * - Auto-Block newly installed APKs
 * - Runs DeviceSecurityEngine (Always-On VPN lock & stalkerware chain audit)
 *
 * Explicit invariant: Never hides, masks, or suppresses the actual Exit Node IP
 * reported to the client via GatewayTelemetry / EgressLeakChecker / UI.
 */
public final class TravelSecurityProfile {
    private static final String TAG = "TravelSecurityProfile";
    private static final String PREF_PREV_BLOCK_DIRECT_IP = "travel_prev_block_direct_ip";
    private static final String PREF_PREV_BLOCK_NEW_APPS = "travel_prev_block_new_apps";
    private static final String PREF_PREV_KILL_SWITCH = "travel_prev_kill_switch";

    private TravelSecurityProfile() {}

    public static final class ActivationStatus {
        public final boolean travelModeEnabled;
        public final boolean killSwitchEnabled;
        public final boolean directIpBlocked;
        public final boolean alwaysOnLockdownActive;
        public final boolean exitNodeClientEnabled;
        @NonNull public final String visibleExitNodeIp;
        public final int stalkerwareThreatsFound;
        public final int deviceScore;

        ActivationStatus(boolean travelModeEnabled,
                         boolean killSwitchEnabled,
                         boolean directIpBlocked,
                         boolean alwaysOnLockdownActive,
                         boolean exitNodeClientEnabled,
                         @NonNull String visibleExitNodeIp,
                         int stalkerwareThreatsFound,
                         int deviceScore) {
            this.travelModeEnabled = travelModeEnabled;
            this.killSwitchEnabled = killSwitchEnabled;
            this.directIpBlocked = directIpBlocked;
            this.alwaysOnLockdownActive = alwaysOnLockdownActive;
            this.exitNodeClientEnabled = exitNodeClientEnabled;
            this.visibleExitNodeIp = visibleExitNodeIp;
            this.stalkerwareThreatsFound = stalkerwareThreatsFound;
            this.deviceScore = deviceScore;
        }
    }

    public static boolean isEnabled(@Nullable Context context) {
        if (context == null) return false;
        return PreferenceManager.getDefaultSharedPreferences(context)
                .getBoolean(Prefs.PREF_TRAVEL_HIGH_RISK_MODE, false);
    }

    /**
     * Enables or disables 1-Tap Travel / High-Risk Mode cleanly while keeping
     * the actual Exit Node public IP completely visible to the client.
     */
    @NonNull
    public static ActivationStatus setEnabled(@NonNull Context context, boolean enable) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        boolean wasEnabled = prefs.getBoolean(Prefs.PREF_TRAVEL_HIGH_RISK_MODE, false);

        if (enable) {
            if (!wasEnabled) {
                prefs.edit()
                        .putBoolean(PREF_PREV_BLOCK_DIRECT_IP, prefs.getBoolean(Prefs.PREF_BLOCK_DIRECT_IP, false))
                        .putBoolean(PREF_PREV_BLOCK_NEW_APPS, prefs.getBoolean(Prefs.PREF_BLOCK_NEW_APPS, false))
                        .putBoolean(PREF_PREV_KILL_SWITCH, prefs.getBoolean(GatewayPreferenceKeys.KILL_SWITCH, true))
                        .apply();
            }
            prefs.edit()
                    .putBoolean(Prefs.PREF_TRAVEL_HIGH_RISK_MODE, true)
                    .putBoolean(Prefs.PREF_BLOCK_DIRECT_IP, true)
                    .putBoolean(Prefs.PREF_BLOCK_NEW_APPS, true)
                    .putBoolean(Prefs.PREF_AUTO_BLOCK_PRIVATE_DNS, true)
                    .putBoolean(GatewayPreferenceKeys.KILL_SWITCH, true)
                    .putBoolean(Prefs.PREF_PERSONAL_GATEWAY_KILL_SWITCH, true)
                    .apply();
            CaptureService.setDirectIpBlocked(true);
            Log.i(TAG, "Travel / High-Risk Mode ENABLED (Direct-IP blocked, Kill-Switch armed; Exit Node IP kept visible to client)");
        } else {
            boolean prevDirectIp = prefs.getBoolean(PREF_PREV_BLOCK_DIRECT_IP, false);
            boolean prevBlockNew = prefs.getBoolean(PREF_PREV_BLOCK_NEW_APPS, false);
            boolean prevKillSwitch = prefs.getBoolean(PREF_PREV_KILL_SWITCH, true);
            prefs.edit()
                    .putBoolean(Prefs.PREF_TRAVEL_HIGH_RISK_MODE, false)
                    .putBoolean(Prefs.PREF_BLOCK_DIRECT_IP, prevDirectIp)
                    .putBoolean(Prefs.PREF_BLOCK_NEW_APPS, prevBlockNew)
                    .putBoolean(GatewayPreferenceKeys.KILL_SWITCH, prevKillSwitch)
                    .putBoolean(Prefs.PREF_PERSONAL_GATEWAY_KILL_SWITCH, prevKillSwitch)
                    .apply();
            CaptureService.setDirectIpBlocked(prevDirectIp);
            Log.i(TAG, "Travel / High-Risk Mode DISABLED (restored prior Direct-IP=" + prevDirectIp + ", Kill-Switch=" + prevKillSwitch + ")");
        }

        // Preserve & refresh actual Exit Node IP visibility for the client UI if active
        String exitIp = GatewayTelemetry.getInstance().getExitNodeIp();
        if (exitIp == null || exitIp.trim().isEmpty()) {
            GatewayProfile active = GatewayProfileManager.getActiveProfile(context);
            if (active != null && active.exitIp != null && !active.exitIp.trim().isEmpty()) {
                exitIp = active.exitIp.trim();
                GatewayTelemetry.getInstance().setExitNodeIp(exitIp);
            } else {
                exitIp = "";
            }
        }

        DeviceSecurityEngine.DevicePosture posture = DeviceSecurityEngine.evaluate(context);
        return new ActivationStatus(
                prefs.getBoolean(Prefs.PREF_TRAVEL_HIGH_RISK_MODE, false),
                prefs.getBoolean(GatewayPreferenceKeys.KILL_SWITCH, true),
                prefs.getBoolean(Prefs.PREF_BLOCK_DIRECT_IP, false),
                posture.isVpnLockdownEnabled,
                prefs.getBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, false),
                exitIp,
                posture.stalkerwareThreatCount,
                posture.overallScore
        );
    }
}
