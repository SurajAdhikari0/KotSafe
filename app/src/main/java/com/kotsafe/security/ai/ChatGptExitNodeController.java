package com.kotsafe.security.ai;

import android.Manifest;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;

import androidx.core.content.ContextCompat;
import androidx.preference.PreferenceManager;

import com.kotsafe.security.ai.ChatGptFirewallController.CommandFailureException;
import com.kotsafe.security.ai.ChatGptFirewallController.StageCallback;
import com.kotsafe.security.model.GeofenceAccessPolicy;
import com.kotsafe.security.model.P2PExitNodeServer;
import com.kotsafe.security.model.P2PExitNodeService;
import com.kotsafe.security.model.backend.CustomHttpProvider;
import com.kotsafe.security.p2p.ExitNodeGpsRouter;
import com.kotsafe.security.p2p.GatewayPreferenceKeys;
import com.kotsafe.security.p2p.SecurePairingBundle;

import org.json.JSONObject;

/**
 * Deterministic remote Exit Node control for MCP set_exit_node_state.
 * Host internet sharing is available to all authorized users; GPS sharing and
 * full LAN access are additionally enforced as MCP-admin-only server-side and
 * always require explicit local device approval.
 */
final class ChatGptExitNodeController {
    private static final long VERIFY_POLL_INTERVAL_MS = 250L;
    private static final long MAX_START_WAIT_MS = 10_000L;
    private static final long MAX_STOP_WAIT_MS = 8_000L;

    interface Backend {
        boolean isDeviceRestricted(Context context);
        boolean isClientModeEnabled(Context context);
        boolean isHostConsentAgreed(Context context);
        boolean isExitEnabledPref(Context context);
        void setExitEnabledPref(Context context, boolean enabled);
        void configureHostCipherIfPresent(Context context);
        boolean isExitServerRunning();
        void startExitNodeService(Context context) throws CommandFailureException;
        void stopExitNodeService(Context context) throws CommandFailureException;
        boolean isFullPowerEdition();
        boolean hasLocationPermission(Context context);
        boolean isShareGpsPref(Context context);
        void setShareGpsPref(Context context, boolean enabled);
        boolean isLocalNetworkFullPref(Context context);
        void setLocalNetworkFullPref(Context context, boolean enabled);
        void sleepMs(long ms) throws InterruptedException;
        long nowSec();
    }

    private static final Backend DEFAULT_BACKEND = new Backend() {
        private SharedPreferences prefs(Context ctx) {
            return PreferenceManager.getDefaultSharedPreferences(ctx);
        }

        @Override public boolean isDeviceRestricted(Context ctx) {
            return GeofenceAccessPolicy.isDeviceRestricted(ctx);
        }

        @Override public boolean isClientModeEnabled(Context ctx) {
            return prefs(ctx).getBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, false);
        }

        @Override public boolean isHostConsentAgreed(Context ctx) {
            return prefs(ctx).getBoolean(GatewayPreferenceKeys.HOST_CONSENT_AGREED, false);
        }

        @Override public boolean isExitEnabledPref(Context ctx) {
            return prefs(ctx).getBoolean(GatewayPreferenceKeys.EXIT_ENABLED, false);
        }

        @Override public void setExitEnabledPref(Context ctx, boolean enabled) {
            prefs(ctx).edit().putBoolean(GatewayPreferenceKeys.EXIT_ENABLED, enabled).apply();
        }

        @Override public void configureHostCipherIfPresent(Context ctx) {
            String bundleUri = prefs(ctx).getString(GatewayPreferenceKeys.HOST_PAIRING_BUNDLE, "");
            if (bundleUri != null && !bundleUri.isEmpty()) {
                try {
                    SecurePairingBundle bundle = SecurePairingBundle.parse(bundleUri);
                    if (bundle != null && bundle.room != null && bundle.pairingSecret != null) {
                        CustomHttpProvider.configureCipher(bundle.room, bundle.pairingSecret);
                    }
                } catch (Exception ignored) {}
            }
        }

        @Override public boolean isExitServerRunning() {
            return P2PExitNodeServer.getInstance().isRunning();
        }

        @Override public void startExitNodeService(Context ctx) throws CommandFailureException {
            try {
                P2PExitNodeService.start(ctx);
            } catch (Exception e) {
                throw new CommandFailureException("FAILED", "EXIT_NODE_START_FAILED",
                        "Could not start Exit Node service: " + e.getMessage());
            }
        }

        @Override public void stopExitNodeService(Context ctx) throws CommandFailureException {
            try {
                P2PExitNodeService.stop(ctx);
            } catch (Exception e) {
                throw new CommandFailureException("FAILED", "EXIT_NODE_STOP_FAILED",
                        "Could not stop Exit Node service: " + e.getMessage());
            }
        }

        @Override public boolean isFullPowerEdition() {
            return ExitNodeGpsRouter.isFullPowerEdition();
        }

        @Override public boolean hasLocationPermission(Context ctx) {
            boolean fine = ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION)
                    == PackageManager.PERMISSION_GRANTED;
            boolean coarse = ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_COARSE_LOCATION)
                    == PackageManager.PERMISSION_GRANTED;
            return fine || coarse;
        }

        @Override public boolean isShareGpsPref(Context ctx) {
            return prefs(ctx).getBoolean(GatewayPreferenceKeys.PREF_SHARE_HOST_GPS, false);
        }

        @Override public void setShareGpsPref(Context ctx, boolean enabled) {
            prefs(ctx).edit().putBoolean(GatewayPreferenceKeys.PREF_SHARE_HOST_GPS, enabled).apply();
        }

        @Override public boolean isLocalNetworkFullPref(Context ctx) {
            return prefs(ctx).getBoolean(GatewayPreferenceKeys.LOCAL_SERVICE_ACCESS, false);
        }

        @Override public void setLocalNetworkFullPref(Context ctx, boolean enabled) {
            prefs(ctx).edit().putBoolean(GatewayPreferenceKeys.LOCAL_SERVICE_ACCESS, enabled).apply();
        }

        @Override public void sleepMs(long ms) throws InterruptedException {
            Thread.sleep(ms);
        }

        @Override public long nowSec() {
            return System.currentTimeMillis() / 1000L;
        }
    };

    private ChatGptExitNodeController() {}

    static JSONObject setExitNodeState(Context context, JSONObject args, long deadlineSec, StageCallback stage)
            throws Exception {
        return setExitNodeState(context, args, deadlineSec, stage, DEFAULT_BACKEND);
    }

    static JSONObject setExitNodeState(Context context, JSONObject args, long deadlineSec,
                                       StageCallback stage, Backend backend) throws Exception {
        if (args == null) {
            throw new CommandFailureException("FAILED", "INVALID_ARGUMENTS", "Exit node settings are required");
        }
        boolean hasEnabled = args.has("enabled") && !args.isNull("enabled");
        boolean hasGps = args.has("share_gps") && !args.isNull("share_gps");
        boolean hasLan = args.has("local_network_full") && !args.isNull("local_network_full");
        if (!hasEnabled && !hasGps && !hasLan) {
            throw new CommandFailureException("FAILED", "INVALID_ARGUMENTS",
                    "Specify at least one of enabled, share_gps, or local_network_full");
        }

        // Pre-flight checks before changing any preference or service state.
        if (hasEnabled && args.getBoolean("enabled")) {
            if (backend.isDeviceRestricted(context)) {
                throw new CommandFailureException("FAILED", "GEOFENCE_RESTRICTED",
                        "Exit Node hosting is prohibited in restricted jurisdictions");
            }
            if (backend.isClientModeEnabled(context)) {
                throw new CommandFailureException("FAILED", "CLIENT_MODE_ACTIVE",
                        "Disable Client VPN routing before enabling Exit Node hosting");
            }
            if (!backend.isHostConsentAgreed(context)) {
                throw new CommandFailureException("FAILED", "HOST_CONSENT_REQUIRED",
                        "Accept Exit Node hosting terms inside KotSafe P2P Hub before enabling remotely");
            }
        }
        if (hasGps && args.getBoolean("share_gps")) {
            if (!backend.isFullPowerEdition()) {
                throw new CommandFailureException("FAILED", "UNSUPPORTED_EDITION",
                        "Host GPS sharing requires the Full Power edition");
            }
            if (!backend.hasLocationPermission(context)) {
                throw new CommandFailureException("FAILED", "LOCATION_PERMISSION_REQUIRED",
                        "Grant location permission to KotSafe on the phone before enabling host GPS sharing");
            }
        }

        if (hasGps) {
            backend.setShareGpsPref(context, args.getBoolean("share_gps"));
        }
        if (hasLan) {
            backend.setLocalNetworkFullPref(context, args.getBoolean("local_network_full"));
        }
        if (hasEnabled) {
            boolean wantEnabled = args.getBoolean("enabled");
            backend.setExitEnabledPref(context, wantEnabled);
            if (wantEnabled) {
                backend.configureHostCipherIfPresent(context);
                stage.onStage("EXECUTING", "Starting Exit Node internet sharing");
                backend.startExitNodeService(context);
            } else {
                stage.onStage("EXECUTING", "Stopping Exit Node internet sharing");
                backend.stopExitNodeService(context);
            }
            stage.onStage("VERIFYING", "Verifying Exit Node runtime state");
            long waitMs = wantEnabled ? MAX_START_WAIT_MS : MAX_STOP_WAIT_MS;
            long waited = 0L;
            boolean verified = backend.isExitServerRunning() == wantEnabled;
            while (!verified && waited < waitMs && backend.nowSec() < deadlineSec) {
                backend.sleepMs(VERIFY_POLL_INTERVAL_MS);
                waited += VERIFY_POLL_INTERVAL_MS;
                verified = backend.isExitServerRunning() == wantEnabled;
            }
            if (!verified) {
                throw new CommandFailureException("FAILED", "EXIT_NODE_VERIFY_TIMEOUT",
                        wantEnabled
                                ? "Exit Node service did not start within verification window"
                                : "Exit Node service did not stop within verification window");
            }
        }

        return new JSONObject()
                .put("exit_node_enabled", backend.isExitEnabledPref(context))
                .put("exit_node_running", backend.isExitServerRunning())
                .put("share_gps", backend.isShareGpsPref(context))
                .put("local_network_full", backend.isLocalNetworkFullPref(context));
    }
}
