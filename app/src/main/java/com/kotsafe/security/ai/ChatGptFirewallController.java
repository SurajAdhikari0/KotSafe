package com.kotsafe.security.ai;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;

import androidx.core.content.ContextCompat;
import androidx.preference.PreferenceManager;

import com.kotsafe.security.CaptureService;
import com.kotsafe.security.Utils;
import com.kotsafe.security.ai.ChatGptAccessSettings.Capability;
import com.kotsafe.security.model.CaptureSettings;
import com.kotsafe.security.model.Prefs;

import org.json.JSONObject;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Deterministic remote firewall and VPN capture execution with pre-flight checks,
 * background foreground-service startup, and live state verification.
 */
final class ChatGptFirewallController {
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final long VERIFY_POLL_INTERVAL_MS = 250L;
    private static final long MAX_VPN_VERIFY_WAIT_MS = 15_000L;
    private static final long MAX_EXISTING_FW_VERIFY_WAIT_MS = 2_500L;

    interface StageCallback {
        void onStage(String state, String diagnosticMessage);
    }

    static final class CommandFailureException extends Exception {
        final String terminalStatus;
        final String errorCode;
        final String diagnosticMessage;

        CommandFailureException(String terminalStatus, String errorCode, String diagnosticMessage) {
            super(diagnosticMessage);
            this.terminalStatus = terminalStatus;
            this.errorCode = errorCode;
            this.diagnosticMessage = ChatGptOperationStore.sanitizeDiagnostic(diagnosticMessage);
        }
    }

    interface Backend {
        boolean isCaptureActive();
        boolean isFirewallRunning();
        boolean hasCaptureError();
        boolean isRootOrPcapMode(Context context);
        boolean isFirewallPrefEnabled(Context context);
        void setFirewallPrefEnabled(Context context, boolean enabled);
        void setFirewallEnabled(boolean enabled);
        boolean hasLocalNetworkPermission(Context context);
        boolean needsOsVpnConsent(Context context);
        void startVpnCaptureService(Context context) throws CommandFailureException;
        void stopVpnCaptureService() throws CommandFailureException;
        void sleepMs(long ms) throws InterruptedException;
        long nowSec();
    }

    private static final Backend DEFAULT_BACKEND = new Backend() {
        @Override public boolean isCaptureActive() { return CaptureService.isServiceActive(); }
        @Override public boolean isFirewallRunning() { return CaptureService.isFirewallRunning(); }
        @Override public boolean hasCaptureError() { return CaptureService.hasError(); }

        @Override public boolean isRootOrPcapMode(Context context) {
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
            return Prefs.isRootCaptureEnabled(prefs) || new CaptureSettings(context, prefs).readFromPcap();
        }

        @Override public boolean isFirewallPrefEnabled(Context context) {
            return Prefs.isFirewallEnabled(context, PreferenceManager.getDefaultSharedPreferences(context));
        }

        @Override public void setFirewallPrefEnabled(Context context, boolean enabled) {
            PreferenceManager.getDefaultSharedPreferences(context).edit()
                    .putBoolean(Prefs.PREF_FIREWALL, enabled).commit();
        }

        @Override public void setFirewallEnabled(boolean enabled) {
            CaptureService.setFirewallEnabled(enabled);
        }

        @Override public boolean hasLocalNetworkPermission(Context context) {
            return Utils.hasLocalNetworkPermission(context);
        }

        @Override public boolean needsOsVpnConsent(Context context) {
            return VpnService.prepare(context) != null;
        }

        @Override public void startVpnCaptureService(Context context) throws CommandFailureException {
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
            CaptureSettings settings = new CaptureSettings(context, prefs);
            Intent intent = new Intent(context.getApplicationContext(), CaptureService.class);
            intent.putExtra("settings", settings);
            CountDownLatch started = new CountDownLatch(1);
            AtomicReference<Throwable> error = new AtomicReference<>();
            MAIN.post(() -> {
                try {
                    ContextCompat.startForegroundService(context.getApplicationContext(), intent);
                } catch (Throwable t) {
                    error.set(t);
                } finally {
                    started.countDown();
                }
            });
            try {
                if (!started.await(5, TimeUnit.SECONDS)) {
                    throw new CommandFailureException("FAILED", "VPN_START_DISPATCH_TIMEOUT",
                            "Main thread did not dispatch VPN firewall startup in time");
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                throw new CommandFailureException("FAILED", "OPERATION_INTERRUPTED",
                        "Interrupted while starting VPN capture service");
            }
            Throwable failure = error.get();
            if (failure != null) {
                if (Build.VERSION.SDK_INT >= 31
                        && failure.getClass().getSimpleName().contains("ForegroundServiceStartNotAllowed")) {
                    throw new CommandFailureException("FAILED", "BACKGROUND_FGS_START_BLOCKED",
                            "Android blocked starting VPN capture from background; open KotSafe once or disable battery restrictions");
                }
                throw new CommandFailureException("FAILED", "VPN_CAPTURE_START_FAILED",
                        "Failed to start KotSafe VPN service: " + failure.getClass().getSimpleName());
            }
        }

        @Override public void stopVpnCaptureService() throws CommandFailureException {
            CountDownLatch stopped = new CountDownLatch(1);
            AtomicReference<Throwable> error = new AtomicReference<>();
            MAIN.post(() -> {
                try {
                    CaptureService.stopService();
                } catch (Throwable t) {
                    error.set(t);
                } finally {
                    stopped.countDown();
                }
            });
            try {
                stopped.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                throw new CommandFailureException("UNKNOWN", "VPN_STOP_INTERRUPTED",
                        "Interrupted while stopping VPN capture service");
            }
            if (error.get() != null) {
                throw new CommandFailureException("UNKNOWN", "VPN_STOP_ERROR",
                        "Error stopping VPN capture service: " + error.get().getClass().getSimpleName());
            }
        }

        @Override public void sleepMs(long ms) throws InterruptedException { Thread.sleep(ms); }
        @Override public long nowSec() { return System.currentTimeMillis() / 1000L; }
    };

    private ChatGptFirewallController() {}

    static JSONObject setFirewallState(Context context, boolean enabled, long deadlineEpochSec,
                                       ChatGptAccessSettings access, StageCallback callback)
            throws Exception {
        return setFirewallState(context, enabled, deadlineEpochSec, access, callback, DEFAULT_BACKEND);
    }

    static JSONObject setFirewallState(Context context, boolean enabled, long deadlineEpochSec,
                                       ChatGptAccessSettings access, StageCallback callback, Backend backend)
            throws Exception {
        if (callback != null) {
            callback.onStage("EXECUTING", enabled ? "Applying firewall activation" : "Disabling firewall engine");
        }
        if (backend.isRootOrPcapMode(context)) {
            throw new CommandFailureException("FAILED", "FIREWALL_UNSUPPORTED_MODE",
                    "Firewall packet filtering requires non-root VPN capture mode");
        }
        if (!enabled) {
            backend.setFirewallPrefEnabled(context, false);
            if (backend.isCaptureActive()) {
                backend.setFirewallEnabled(false);
            }
            if (callback != null) {
                callback.onStage("VERIFYING", "Verifying firewall engine stopped");
            }
            waitUntil(() -> !backend.isFirewallRunning(), backend, deadlineEpochSec, MAX_EXISTING_FW_VERIFY_WAIT_MS);
            if (backend.isFirewallRunning() || backend.isFirewallPrefEnabled(context)) {
                throw new CommandFailureException("FAILED", "FIREWALL_STOP_VERIFICATION_FAILED",
                        "Firewall engine did not confirm disabled state");
            }
            return new JSONObject()
                    .put("observed_at", backend.nowSec())
                    .put("source", "kotsafe_android")
                    .put("firewall_engine_running", false)
                    .put("firewall_pref_enabled", false)
                    .put("vpn_capture_active", backend.isCaptureActive())
                    .put("verification", "Verified firewall disabled in KotSafe");
        }

        boolean startedVpnCapture = false;
        if (!backend.isCaptureActive()) {
            if (!backend.hasLocalNetworkPermission(context)) {
                throw new CommandFailureException("FAILED", "LOCAL_NETWORK_PERMISSION_MISSING",
                        "Android local network permission is required to start the VPN firewall");
            }
            if (backend.needsOsVpnConsent(context)) {
                throw new CommandFailureException("FAILED", "VPN_CONSENT_REQUIRED",
                        "Android VPN consent has not been granted in KotSafe");
            }
            if (access == null || !access.isSelected(Capability.VPN)) {
                throw new CommandFailureException("FAILED", "VPN_PERMISSION_NOT_GRANTED",
                        "VPN control permission is disabled for ChatGPT in KotSafe while VPN capture is stopped");
            }
            backend.setFirewallPrefEnabled(context, true);
            backend.startVpnCaptureService(context);
            startedVpnCapture = true;
        } else {
            backend.setFirewallPrefEnabled(context, true);
            backend.setFirewallEnabled(true);
        }

        if (callback != null) {
            callback.onStage("VERIFYING", startedVpnCapture
                    ? "Verifying VPN capture and firewall engine activation"
                    : "Verifying native firewall engine running");
        }

        long maxWaitMs = startedVpnCapture ? MAX_VPN_VERIFY_WAIT_MS : MAX_EXISTING_FW_VERIFY_WAIT_MS;
        long deadlineMs = System.currentTimeMillis() + Math.min(maxWaitMs, Math.max(1000L, (deadlineEpochSec - backend.nowSec()) * 1000L));
        while (System.currentTimeMillis() < deadlineMs) {
            if (backend.hasCaptureError()) {
                throw new CommandFailureException("FAILED", "VPN_CAPTURE_ERROR",
                        "KotSafe VPN firewall service reported an initialization error during startup");
            }
            if (backend.isCaptureActive()) {
                if (!backend.isFirewallRunning()) {
                    backend.setFirewallEnabled(true);
                }
                if (backend.isFirewallRunning()) {
                    break;
                }
            }
            backend.sleepMs(VERIFY_POLL_INTERVAL_MS);
        }

        if (!backend.isCaptureActive()) {
            throw new CommandFailureException("FAILED", "VPN_CAPTURE_START_TIMEOUT",
                    "KotSafe VPN capture service did not enter active state before timeout");
        }
        if (!backend.isFirewallRunning()) {
            throw new CommandFailureException("FAILED", "FIREWALL_START_VERIFICATION_FAILED",
                    "VPN capture is active, but firewall engine failed to verify running state");
        }
        return new JSONObject()
                .put("observed_at", backend.nowSec())
                .put("source", "kotsafe_android")
                .put("firewall_engine_running", true)
                .put("firewall_pref_enabled", backend.isFirewallPrefEnabled(context))
                .put("vpn_capture_active", true)
                .put("started_vpn_capture", startedVpnCapture)
                .put("verification", "KotSafe VPN capture active and firewall engine verified running");
    }

    static JSONObject setVpnState(Context context, boolean start, long deadlineEpochSec,
                                  StageCallback callback) throws Exception {
        return setVpnState(context, start, deadlineEpochSec, callback, DEFAULT_BACKEND);
    }

    static JSONObject setVpnState(Context context, boolean start, long deadlineEpochSec,
                                  StageCallback callback, Backend backend) throws Exception {
        if (callback != null) {
            callback.onStage("EXECUTING", start ? "Starting VPN capture service" : "Stopping VPN capture service");
        }
        if (start != backend.isCaptureActive()) {
            if (start) {
                if (!backend.hasLocalNetworkPermission(context)) {
                    throw new CommandFailureException("FAILED", "LOCAL_NETWORK_PERMISSION_MISSING",
                            "Android local network permission is required to start VPN capture");
                }
                if (backend.needsOsVpnConsent(context)) {
                    throw new CommandFailureException("FAILED", "VPN_CONSENT_REQUIRED",
                            "Android VPN consent has not been granted in KotSafe");
                }
                backend.startVpnCaptureService(context);
            } else {
                backend.stopVpnCaptureService();
            }
        }
        if (callback != null) {
            callback.onStage("VERIFYING", "Verifying VPN capture service state");
        }
        waitUntil(() -> backend.isCaptureActive() == start || (start && backend.hasCaptureError()),
                backend, deadlineEpochSec, MAX_VPN_VERIFY_WAIT_MS);
        if (start && backend.hasCaptureError()) {
            throw new CommandFailureException("FAILED", "VPN_CAPTURE_ERROR",
                    "KotSafe VPN capture service reported an error while starting");
        }
        if (backend.isCaptureActive() != start) {
            throw new CommandFailureException(start ? "FAILED" : "UNKNOWN",
                    start ? "VPN_CAPTURE_START_TIMEOUT" : "VPN_STOP_NOT_CONFIRMED",
                    start ? "VPN capture service did not start within timeout"
                          : "VPN capture service stop could not be verified");
        }
        return new JSONObject()
                .put("observed_at", backend.nowSec())
                .put("source", "kotsafe_android")
                .put("vpn_capture_active", backend.isCaptureActive())
                .put("firewall_engine_running", backend.isFirewallRunning())
                .put("verification", "Capture service state verified");
    }

    private interface Condition { boolean met(); }

    private static void waitUntil(Condition cond, Backend backend, long deadlineEpochSec, long maxWaitMs)
            throws InterruptedException {
        long deadlineMs = System.currentTimeMillis() + Math.min(maxWaitMs, Math.max(1000L, (deadlineEpochSec - backend.nowSec()) * 1000L));
        while (!cond.met() && System.currentTimeMillis() < deadlineMs) {
            backend.sleepMs(VERIFY_POLL_INTERVAL_MS);
        }
    }
}
