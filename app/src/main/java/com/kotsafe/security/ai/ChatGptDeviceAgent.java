package com.kotsafe.security.ai;

import android.Manifest;
import android.app.Activity;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import androidx.appcompat.app.AlertDialog;
import androidx.core.app.NotificationCompat;
import androidx.core.content.ContextCompat;
import androidx.preference.PreferenceManager;

import com.kotsafe.security.BuildConfig;
import com.kotsafe.security.CaptureService;
import com.kotsafe.security.R;
import com.kotsafe.security.activities.prefs.SettingsActivity;
import com.kotsafe.security.ai.ChatGptAccessSettings.Capability;
import com.kotsafe.security.model.CaptureStats;
import com.kotsafe.security.model.KotSafeUserManager;
import com.kotsafe.security.model.ScanModeConfig;
import com.kotsafe.security.model.ScanReportDbHelper;
import com.kotsafe.security.model.ScanReportEntry;
import com.kotsafe.security.services.AntivirusScanService;
import com.kotsafe.security.model.AntivirusScanEngine;

import org.json.JSONArray;
import org.json.JSONObject;
import java.lang.ref.WeakReference;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;

/** Paired device agent; background polling is owned by a visible foreground service. */
public final class ChatGptDeviceAgent {
    private static final ScheduledExecutorService EXECUTOR = Executors.newSingleThreadScheduledExecutor();
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final OkHttpClient HTTP = new OkHttpClient.Builder()
            .followRedirects(false).followSslRedirects(false)
            .connectTimeout(10, TimeUnit.SECONDS).readTimeout(15, TimeUnit.SECONDS)
            .callTimeout(20, TimeUnit.SECONDS).build();
    private static volatile WeakReference<Activity> foreground = new WeakReference<>(null);
    private static volatile Context background;
    private static java.util.concurrent.ScheduledFuture<?> task;
    private static final String APPROVAL_CHANNEL = "chatgpt_approval_requests";
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Map<String, PendingApproval> PENDING_APPROVALS = new ConcurrentHashMap<>();

    private static final class PendingApproval {
        final String nonce;
        final CountDownLatch latch = new CountDownLatch(1);
        final AtomicReference<Boolean> approved = new AtomicReference<>();

        PendingApproval(String nonce) { this.nonce = nonce; }
    }

    private enum ApprovalOutcome { APPROVED, REJECTED, EXPIRED, PERMISSION_MISSING }

    static final class PermanentConnectorRejection extends IllegalStateException {
        PermanentConnectorRejection(String message) { super(message); }
    }
    private static final Map<String, Capability> ACTIONS = new LinkedHashMap<>();
    static {
        ACTIONS.put("get_device_status", Capability.STATUS);
        ACTIONS.put("get_soc_posture", Capability.STATUS);
        ACTIONS.put("find_my_device", Capability.STATUS);
        ACTIONS.put("get_traffic_summary", Capability.TRAFFIC);
        ACTIONS.put("get_detection_engine_status", Capability.STATUS);
        ACTIONS.put("get_incident_timeline", Capability.TRAFFIC);
        ACTIONS.put("get_false_positive_statistics", Capability.TRAFFIC);
        ACTIONS.put("investigate_security_finding", Capability.TRAFFIC);
        ACTIONS.put("get_incident_evidence", Capability.TRAFFIC);
        ACTIONS.put("get_application_integrity", Capability.TRAFFIC);
        ACTIONS.put("get_tls_fingerprint_history", Capability.TRAFFIC);
        ACTIONS.put("get_threat_confidence", Capability.TRAFFIC);
        ACTIONS.put("reanalyze_security_finding", Capability.TRAFFIC);
        ACTIONS.put("submit_false_positive_feedback", Capability.TRAFFIC);
        ACTIONS.put("get_network_incidents", Capability.TRAFFIC);
        ACTIONS.put("run_local_analysis", Capability.LOCAL_AI);
        ACTIONS.put("get_shared_scan_report", Capability.REPORTS);
        ACTIONS.put("get_protection_timeline", Capability.STATUS);
        ACTIONS.put("get_security_report", Capability.REPORTS);
        ACTIONS.put("get_diagnostics", Capability.DIAGNOSTICS);
        ACTIONS.put("list_exit_nodes", Capability.EXIT_NODES);
        ACTIONS.put("set_firewall_state", Capability.FIREWALL);
        ACTIONS.put("set_vpn_state", Capability.VPN);
        ACTIONS.put("set_exit_node_state", Capability.EXIT_NODES);
        ACTIONS.put("start_scan", Capability.SCANS);
        ACTIONS.put("get_scan_status", Capability.SCANS);
        ACTIONS.put("control_scan", Capability.SCANS);
        ACTIONS.put("list_scan_jobs", Capability.SCANS);
        ACTIONS.put("get_scan_findings", Capability.REPORTS);
        ACTIONS.put("get_scan_history", Capability.REPORTS);
        ACTIONS.put("get_antivirus_diagnostics", Capability.DIAGNOSTICS);
        ACTIONS.put("probe_exit_nodes", Capability.EXIT_NODES);
        ACTIONS.put("recommend_exit_node", Capability.EXIT_NODES);
        ACTIONS.put("lookup_threat_indicator", Capability.THREAT_INTELLIGENCE);
        ACTIONS.put("contain_threat", Capability.FIREWALL);
    }

    // Exact 16-action set accepted by the legacy 16-action MCP server (max_length=32).
    // Used strictly as a narrower read/write subset fallback when /agent/poll returns HTTP 400 invalid_request.
    static final List<String> LEGACY_POLL_ACTIONS = java.util.Collections.unmodifiableList(java.util.Arrays.asList(
            "get_device_status", "get_soc_posture", "find_my_device", "get_traffic_summary",
            "get_network_incidents", "run_local_analysis", "get_security_report", "get_diagnostics",
            "list_exit_nodes", "set_firewall_state", "set_vpn_state", "start_scan",
            "probe_exit_nodes", "recommend_exit_node", "lookup_threat_indicator", "contain_threat"
    ));
    private static final long FULL_SCHEMA_RETRY_INTERVAL_MS = 30L * 60L * 1000L;

    public enum LinkState {
        CONNECTED, RETRY, RECONNECT;

        static LinkState afterFailure(Exception failure) {
            return failure instanceof DeviceAccessDenied ? RECONNECT : RETRY;
        }
    }

    public static final class CheckIn {
        public final String deviceId;
        public final LinkState state;
        public final long lastSuccess;

        CheckIn(String deviceId, LinkState state, long lastSuccess) {
            this.deviceId = deviceId;
            this.state = state;
            this.lastSuccess = lastSuccess;
        }
    }

    private static final androidx.lifecycle.MutableLiveData<CheckIn> CHECK_INS =
            new androidx.lifecycle.MutableLiveData<>();
    // Written only on the serial agent executor, including when the UI is paused.
    private static CheckIn latest;
    private static final AtomicBoolean enrolling = new AtomicBoolean();
    private static final AtomicBoolean forceNextTick = new AtomicBoolean();
    private static int consecutiveFailures = 0;
    private static long nextAttemptAtMs = 0L;
    private static volatile boolean legacyPollFallbackActive = false;
    private static volatile long fullSchemaRetryAtMs = 0L;
    private static volatile String lastErrorSummary = "";

    private static final java.util.Set<String> SAFE_ERROR_CODES = new java.util.HashSet<>(
            java.util.Arrays.asList("invalid_request", "access_denied", "rate_limited", "application_json_required"));

    public static java.util.EnumSet<Capability> defaultExitNodeCapabilities() {
        return java.util.EnumSet.of(Capability.STATUS, Capability.EXIT_NODES, Capability.DIAGNOSTICS);
    }

    static boolean shouldDeferPollForBackoff(boolean force, long nowMs, long retryAfterMs) {
        return !force && nowMs < retryAfterMs;
    }

    static boolean isPollSchemaRejection(Throwable failure) {
        return failure != null
                && "Connector error (HTTP 400 invalid_request)".equals(failure.getMessage());
    }

    static boolean shouldUseLegacyPollActions(boolean forced, boolean fallbackActive,
                                              long nowMs, long retryFullAtMs) {
        return !forced && fallbackActive && nowMs < retryFullAtMs;
    }

    static List<String> selectPollActions(boolean useLegacySubset) {
        return useLegacySubset ? LEGACY_POLL_ACTIONS : new java.util.ArrayList<>(ACTIONS.keySet());
    }

    static String redactErrorSummary(Throwable failure) {
        if (failure == null) return "Unknown error";
        String msg = failure.getMessage();
        if (msg != null && !msg.isEmpty()) {
            if (msg.startsWith("Connector error (HTTP ")
                    || msg.startsWith("Connector rejected operation update: HTTP ")
                    || "Unauthenticated".equals(msg)
                    || "Missing identity token".equals(msg)
                    || "Account changed".equals(msg)
                    || "Connector not configured".equals(msg)
                    || "Invalid device enrollment".equals(msg)
                    || "Response too large".equals(msg)) {
                return msg;
            }
        }
        return failure.getClass().getSimpleName();
    }

    public static final class ConnectionDiagnostics {
        public final String registrationStatus;
        public final String authStatus;
        public final long lastHeartbeatMs;
        public final String lastError;
        public final String serverUrl;
        public final int consecutiveFailures;
        public final long nextRetryInSeconds;

        ConnectionDiagnostics(String registrationStatus, String authStatus, long lastHeartbeatMs,
                              String lastError, String serverUrl, int consecutiveFailures, long nextRetryInSeconds) {
            this.registrationStatus = registrationStatus;
            this.authStatus = authStatus;
            this.lastHeartbeatMs = lastHeartbeatMs;
            this.lastError = lastError;
            this.serverUrl = serverUrl;
            this.consecutiveFailures = consecutiveFailures;
            this.nextRetryInSeconds = nextRetryInSeconds;
        }
    }

    public static int computeBackoffSeconds(int failures) {
        if (failures <= 0) return 0;
        int shift = Math.min(failures - 1, 6);
        return Math.min(300, 5 * (1 << shift));
    }

    public static ConnectionDiagnostics getDiagnostics(Context context) {
        ChatGptDeviceSession session = new ChatGptDeviceSession(context);
        boolean paired = session.isPaired();
        String enrolledId = session.enrolledId();
        String regStatus = paired ? ("Paired (" + (enrolledId != null ? enrolledId : "active") + ")")
                : (enrolledId != null ? ("Expired/Invalid (" + enrolledId + ")") : "Not paired");
        String authStatus = KotSafeUserManager.isUserAuthenticated(context) ? "Signed in" : "Not signed in";
        long lastHb = latest != null ? latest.lastSuccess : 0L;
        long now = System.currentTimeMillis();
        long nextRetry = nextAttemptAtMs > now ? ((nextAttemptAtMs - now + 999L) / 1000L) : 0L;
        String server = ChatGptDeviceSession.isConfigured() ? BuildConfig.CHATGPT_CONNECTOR_URL : "Not configured";
        return new ConnectionDiagnostics(regStatus, authStatus, lastHb, lastErrorSummary, server, consecutiveFailures, nextRetry);
    }

    public static androidx.lifecycle.LiveData<CheckIn> checkIns() { return CHECK_INS; }

    private static void recordCheckIn(String deviceId, LinkState state) {
        long previous = latest != null && deviceId.equals(latest.deviceId) ? latest.lastSuccess : 0;
        latest = new CheckIn(deviceId, state, state == LinkState.CONNECTED ? System.currentTimeMillis() : previous);
        CHECK_INS.postValue(latest);
    }

    static final class DeviceAccessDenied extends java.io.IOException {}

    private ChatGptDeviceAgent() {}

    public static synchronized void resume(Activity activity) {
        if (!ChatGptDeviceSession.isConfigured()) return;
        foreground = new WeakReference<>(activity);
        if (new ChatGptDeviceSession(activity).isPaired()) {
            try {
                androidx.core.content.ContextCompat.startForegroundService(activity,
                        new android.content.Intent(activity, ChatGptAgentService.class));
            } catch (RuntimeException unavailable) { /* Foreground UI polling remains available. */ }
        }
        schedule();
    }

    private static void schedule() {
        if (task == null || task.isCancelled()) {
            task = EXECUTOR.scheduleWithFixedDelay(() -> tick(false), 0, 30, TimeUnit.SECONDS);
        }
    }

    public static synchronized void startBackground(Context context) {
        background = context.getApplicationContext();
        schedule();
    }

    public static synchronized void stopBackground() {
        background = null;
        if (foreground.get() == null && task != null) { task.cancel(false); task = null; }
    }

    public static synchronized void pause(Activity activity) {
        if (foreground.get() == activity) {
            foreground.clear();
            if (background == null) {
                if (task != null) task.cancel(false);
                task = null;
            }
        }
    }

    static boolean requiresLocalApproval(String action, ChatGptAccessSettings access) {
        if ("submit_false_positive_feedback".equals(action) || "get_application_integrity".equals(action)
                || "contain_threat".equals(action) || "set_firewall_state".equals(action)
                || "set_vpn_state".equals(action) || "set_exit_node_state".equals(action)) return true;
        boolean gated = "control_scan".equals(action) || "start_scan".equals(action) || "probe_exit_nodes".equals(action);
        if (!gated) return false;
        return access == null || !access.isAutoApproveWritesEnabled();
    }

    public static void refresh() {
        if (!ChatGptDeviceSession.isConfigured()) return;
        forceNextTick.set(true);
        EXECUTOR.execute(() -> tick(true));
    }

    public interface Completion { void done(boolean success); }
    public interface AuthorizeCallback { void done(String authorizeUrl); }

    private interface FirebaseAction { void run(String uid, String firebaseToken) throws Exception; }

    private static void runWithFirebaseToken(Context context, FirebaseAction action, Runnable onError) {
        String uid = KotSafeUserManager.getUid(context);
        com.google.firebase.auth.FirebaseUser user = com.google.firebase.auth.FirebaseAuth.getInstance().getCurrentUser();
        if (uid == null || uid.isEmpty() || user == null || !KotSafeUserManager.isUserAuthenticated(context)) {
            lastErrorSummary = "Unauthenticated";
            MAIN.post(onError);
            return;
        }
        user.getIdToken(true).addOnSuccessListener(identity -> EXECUTOR.execute(() -> {
            try {
                if (!KotSafeUserManager.isUserAuthenticated(context)) throw new IllegalStateException("Unauthenticated");
                String firebaseToken = identity.getToken();
                if (firebaseToken == null || firebaseToken.isEmpty()) throw new IllegalStateException("Missing identity token");
                action.run(uid, firebaseToken);
            } catch (Exception unavailable) {
                /* Never log pairing code, handoff, token, or arbitrary server body. */
                lastErrorSummary = redactErrorSummary(unavailable);
                MAIN.post(onError);
            }
        })).addOnFailureListener(failure -> {
            lastErrorSummary = redactErrorSummary(failure);
            MAIN.post(onError);
        });
    }

    public static void enroll(Context context, String code, Completion completion) {
        runWithFirebaseToken(context, (uid, firebaseToken) -> {
            if (!code.matches("[A-Za-z0-9_-]{43}")) throw new IllegalStateException("Invalid enrollment");
            JSONObject result = post("/agent/enroll", new JSONObject().put("code", code), firebaseToken);
            if (!uid.equals(KotSafeUserManager.getUid(context))) throw new IllegalStateException("Account changed");
            new ChatGptDeviceSession(context).save(result);
            MAIN.post(() -> completion.done(true));
        }, () -> completion.done(false));
    }

    private static JSONObject buildDeviceRequest(String deviceName, java.util.Collection<Capability> capabilities)
            throws Exception {
        JSONArray caps = new JSONArray();
        if (capabilities != null) {
            for (Capability capability : capabilities) {
                if (capability != null) caps.put(capability.key());
            }
        }
        String cleanName = deviceName == null || deviceName.trim().isEmpty() ? "KotSafe Android" : deviceName.trim();
        if (cleanName.length() > 80) cleanName = cleanName.substring(0, 80);
        return new JSONObject().put("device_name", cleanName).put("capabilities", caps);
    }

    private static void saveEnrollmentAndCapabilities(Context context, String uid, JSONObject result,
                                                      boolean preserveExistingChoices) throws Exception {
        if (!uid.equals(KotSafeUserManager.getUid(context))) throw new IllegalStateException("Account changed");
        new ChatGptDeviceSession(context).save(result, !preserveExistingChoices);
        JSONArray granted = result.optJSONArray("granted_capabilities");
        if (granted != null) {
            java.util.Set<Capability> grantedSet = java.util.EnumSet.noneOf(Capability.class);
            for (int i = 0; i < granted.length(); i++) {
                Capability cap = Capability.fromKey(granted.optString(i, ""));
                if (cap != null) grantedSet.add(cap);
            }
            ChatGptAccessSettings access = new ChatGptAccessSettings(context);
            for (Capability cap : Capability.values()) {
                boolean enabled = grantedSet.contains(cap);
                if (enabled || preserveExistingChoices) {
                    access.setSelected(cap, enabled);
                }
            }
        }
        consecutiveFailures = 0;
        nextAttemptAtMs = 0L;
        legacyPollFallbackActive = false;
        fullSchemaRetryAtMs = 0L;
        lastErrorSummary = "";
    }

    public static void selfEnroll(Context context, String deviceName,
                                  java.util.Collection<Capability> capabilities, Completion completion) {
        selfEnroll(context, deviceName, capabilities, false, completion);
    }

    public static void selfEnroll(Context context, String deviceName,
                                  java.util.Collection<Capability> capabilities,
                                  boolean preserveExistingChoices, Completion completion) {
        if (!enrolling.compareAndSet(false, true)) {
            MAIN.post(() -> completion.done(false));
            return;
        }
        Completion finished = success -> {
            enrolling.set(false);
            completion.done(success);
        };
        runWithFirebaseToken(context, (uid, firebaseToken) -> {
            JSONObject body = buildDeviceRequest(deviceName, capabilities);
            JSONObject result = post("/agent/self-enroll", body, firebaseToken);
            saveEnrollmentAndCapabilities(context, uid, result, preserveExistingChoices);
            MAIN.post(() -> finished.done(true));
        }, () -> finished.done(false));
    }

    public static void startConnect(Context context, String deviceName,
                                    java.util.Collection<Capability> capabilities, AuthorizeCallback callback) {
        runWithFirebaseToken(context, (uid, firebaseToken) -> {
            JSONObject body = buildDeviceRequest(deviceName, capabilities);
            JSONObject result = post("/connect/start", body, firebaseToken);
            if (!uid.equals(KotSafeUserManager.getUid(context))) throw new IllegalStateException("Account changed");
            String authorizeUrl = result.optString("authorize_url", "");
            String prefix = BuildConfig.CHATGPT_CONNECTOR_URL + "/connect/authorize?";
            if (!authorizeUrl.startsWith(prefix)) throw new IllegalStateException("Untrusted authorize URL");
            MAIN.post(() -> callback.done(authorizeUrl));
        }, () -> callback.done(null));
    }

    public static void completeHandoff(Context context, String handoff, Completion completion) {
        runWithFirebaseToken(context, (uid, firebaseToken) -> {
            if (handoff == null || !handoff.matches("[A-Za-z0-9_-]{43}")) throw new IllegalStateException("Invalid handoff");
            JSONObject result = post("/agent/complete-handoff", new JSONObject().put("handoff", handoff), firebaseToken);
            saveEnrollmentAndCapabilities(context, uid, result, false);
            MAIN.post(() -> completion.done(true));
        }, () -> completion.done(false));
    }

    public static void disconnect(Context context, Completion completion) {
        ChatGptDeviceSession session = new ChatGptDeviceSession(context);
        JSONObject stored;
        try { stored = session.read(); } catch (Exception failure) { stored = null; }
        session.clear(); // Local denial is immediate, including when the server is unavailable.
        legacyPollFallbackActive = false;
        fullSchemaRetryAtMs = 0L;
        context.stopService(new android.content.Intent(context, ChatGptAgentService.class));
        final JSONObject credentials = stored;
        EXECUTOR.execute(() -> {
            boolean revoked = credentials == null;
            try {
                if (credentials != null) post("/agent/disconnect", new JSONObject(), credentials.getString("token"));
                revoked = true;
            } catch (Exception failure) { /* Server expiry / operator revocation remains available. */ }
            final boolean result = revoked;
            MAIN.post(() -> completion.done(result));
        });
    }

    private static JSONObject post(String path, JSONObject body, String token) throws Exception {
        if (!ChatGptDeviceSession.isConfigured()) throw new IllegalStateException("Connector not configured");
        Request.Builder builder = new Request.Builder().url(BuildConfig.CHATGPT_CONNECTOR_URL + path)
                .post(RequestBody.create(MediaType.get("application/json"), body.toString()));
        if (token != null) builder.header("Authorization", "Bearer " + token);
        try (Response response = HTTP.newCall(builder.build()).execute()) {
            if (path.equals("/agent/poll") && response.code() == 403) {
                String error = new JSONObject(response.peekBody(1024).string()).optString("error");
                if ("access_denied".equals(error)) throw new DeviceAccessDenied();
            }
            if ((path.equals("/agent/result") || path.equals("/agent/state"))
                    && (response.code() == 400 || response.code() == 403)) {
                throw new PermanentConnectorRejection("Connector rejected operation update: HTTP " + response.code());
            }
            if (!response.isSuccessful() || response.body() == null) {
                String safeCode = "";
                try {
                    if (response.body() != null) {
                        String raw = new JSONObject(response.peekBody(1024).string()).optString("error", "");
                        if (SAFE_ERROR_CODES.contains(raw)) safeCode = " " + raw;
                    }
                } catch (Exception ignored) {}
                throw new IllegalStateException("Connector error (HTTP " + response.code() + safeCode + ")");
            }
            okio.BufferedSource source = response.body().source();
            source.request(32769);
            if (source.buffer().size() > 32768) throw new IllegalStateException("Response too large");
            return new JSONObject(source.readUtf8());
        }
    }

    static String measurementToken(Context context, String operationId, String exitIp) throws Exception {
        JSONObject session = new ChatGptDeviceSession(context).read();
        if (session == null) throw new IllegalStateException("Device authorization unavailable");
        JSONObject result = post("/agent/probe-token", new JSONObject().put("operation_id", operationId)
                .put("exit_ip", exitIp), session.getString("token"));
        String token = result.getString("measurement_token");
        if (token.isEmpty() || token.length() > 8192 || token.contains("\r") || token.contains("\n"))
            throw new IllegalStateException("Invalid measurement credential");
        return token;
    }

    static void onNotificationApprovalDecision(String operationId, String nonce, boolean approved) {
        PendingApproval pending = PENDING_APPROVALS.get(operationId);
        if (pending != null && pending.nonce.equals(nonce)) {
            pending.approved.compareAndSet(null, approved);
            pending.latch.countDown();
        }
    }

    private static void reportProgress(ChatGptOperationStore store, String operationId, String newState,
                                       String errorCode, String diagMsg, String token) {
        long now = System.currentTimeMillis() / 1000L;
        String cleanDiag = ChatGptOperationStore.sanitizeDiagnostic(diagMsg);
        store.recordTransition(operationId, newState, errorCode, cleanDiag, null, now);
        try {
            JSONObject body = new JSONObject()
                    .put("operation_id", operationId)
                    .put("state", newState);
            if (errorCode != null) body.put("error_code", errorCode);
            if (cleanDiag != null) body.put("diagnostic_message", cleanDiag);
            post("/agent/state", body, token);
        } catch (Exception ignored) {
            // Local state machine remains persisted even if intermediate upload drops.
        }
    }

    private static void syncTerminal(ChatGptOperationStore store, String operationId, String status,
                                     JSONObject data, String errorCode, String diagMsg, String token) {
        long now = System.currentTimeMillis() / 1000L;
        String cleanDiag = ChatGptOperationStore.sanitizeDiagnostic(diagMsg);
        JSONObject payload = data != null ? data : new JSONObject();
        store.recordTransition(operationId, status, errorCode, cleanDiag, payload.toString(), now);
        uploadTerminalResult(store, operationId, status, payload, errorCode, cleanDiag, token);
    }

    private static void uploadTerminalResult(ChatGptOperationStore store, String operationId, String status,
                                             JSONObject payload, String errorCode, String cleanDiag, String token) {
        try {
            JSONObject body = new JSONObject()
                    .put("operation_id", operationId)
                    .put("status", status)
                    .put("data", payload);
            if (errorCode != null) body.put("error_code", errorCode);
            if (cleanDiag != null) body.put("diagnostic_message", cleanDiag);
            post("/agent/result", body, token);
            store.markTerminalSynced(operationId);
        } catch (PermanentConnectorRejection rejected) {
            store.markTerminalSynced(operationId);
        } catch (Exception transientError) {
            // Leave unsynced in SQLite; retried safely on next check-in before deadline.
        }
    }

    private static void recoverAndSyncPending(ChatGptOperationStore store, String deviceId,
                                              ChatGptAccessSettings access, String token) {
        long now = System.currentTimeMillis() / 1000L;
        List<ChatGptOperationStore.OperationRecord> pending = store.recoverAndCollectPending(deviceId, now);
        for (ChatGptOperationStore.OperationRecord rec : pending) {
            Capability cap = ACTIONS.get(rec.action);
            if (cap == null || !access.isSelected(cap)) {
                store.markTerminalSynced(rec.operationId);
                continue;
            }
            JSONObject payload;
            try {
                payload = rec.resultJson != null ? new JSONObject(rec.resultJson) : new JSONObject();
            } catch (Exception malformed) {
                payload = new JSONObject();
            }
            uploadTerminalResult(store, rec.operationId, rec.state, payload,
                    rec.errorCode, rec.diagnosticMessage, token);
        }
    }

    private static void tick(boolean force) {
        boolean forced = force || forceNextTick.getAndSet(false);
        Activity activity = foreground.get();
        Context context = background;
        if (context == null && activity != null && !activity.isFinishing()) context = activity.getApplicationContext();
        if (context == null) return;
        try {
            ChatGptDeviceSession session = new ChatGptDeviceSession(context);
            JSONObject credentials = session.read();
            if (credentials == null) {
                context.stopService(new android.content.Intent(context, ChatGptAgentService.class));
                return;
            }
            ChatGptAccessSettings access = new ChatGptAccessSettings(context);
            JSONArray permissions = new JSONArray();
            java.util.Set<Capability> selectedAtStart = java.util.EnumSet.noneOf(Capability.class);
            for (Capability capability : Capability.values()) {
                if (access.isSelected(capability)) {
                    selectedAtStart.add(capability);
                    permissions.put(capability.preferenceKey().substring("chatgpt_access_".length()));
                }
            }
            String deviceId = credentials.getString("device_id");
            String deviceToken = credentials.getString("token");
            ChatGptOperationStore opStore = ChatGptOperationStore.getInstance(context);
            recoverAndSyncPending(opStore, deviceId, access, deviceToken);

            JSONObject poll;
            long nowMs = System.currentTimeMillis();
            if (shouldDeferPollForBackoff(forced, nowMs, nextAttemptAtMs)) {
                return;
            }
            if (forced) {
                forceNextTick.set(false);
            }
            boolean useLegacyActions = shouldUseLegacyPollActions(
                    forced, legacyPollFallbackActive, nowMs, fullSchemaRetryAtMs);
            try {
                try {
                    poll = post("/agent/poll", new JSONObject().put("permissions", permissions)
                            .put("supported_actions", new JSONArray(selectPollActions(useLegacyActions))), deviceToken);
                    if (!useLegacyActions) {
                        legacyPollFallbackActive = false;
                        fullSchemaRetryAtMs = 0L;
                    }
                } catch (Exception firstFailure) {
                    if (useLegacyActions || !isPollSchemaRejection(firstFailure)) {
                        throw firstFailure;
                    }
                    poll = post("/agent/poll", new JSONObject().put("permissions", permissions)
                            .put("supported_actions", new JSONArray(LEGACY_POLL_ACTIONS)), deviceToken);
                    legacyPollFallbackActive = true;
                    fullSchemaRetryAtMs = System.currentTimeMillis() + FULL_SCHEMA_RETRY_INTERVAL_MS;
                }
                if (!poll.has("command")) throw new java.io.IOException("Invalid check-in");
                consecutiveFailures = 0;
                nextAttemptAtMs = 0L;
                lastErrorSummary = "";
            } catch (Exception unavailable) {
                consecutiveFailures++;
                int backoffSec = computeBackoffSeconds(consecutiveFailures);
                nextAttemptAtMs = System.currentTimeMillis() + backoffSec * 1000L;
                lastErrorSummary = redactErrorSummary(unavailable);
                LinkState failState = LinkState.afterFailure(unavailable);
                recordCheckIn(deviceId, failState);
                // Do not silently re-enroll revoked devices; require explicit user action to renew.
                return;
            }
            recordCheckIn(deviceId, LinkState.CONNECTED);
            JSONObject command = poll.optJSONObject("command");
            if (command == null) return;
            String id = command.getString("operation_id");
            String requestId = command.optString("request_id", id);
            String action = command.getString("action");
            long deadline = command.getLong("expires_at");
            if (!id.matches("[a-f0-9]{32}")) return;

            JSONObject rawArgs = command.optJSONObject("parameters");
            SharedPreferences legacyJournal = context.getSharedPreferences("chatgpt_operation_journal", Context.MODE_PRIVATE);
            long now = System.currentTimeMillis() / 1000L;
            boolean duplicateLegacy = legacyJournal.contains(id);
            boolean admitted = !duplicateLegacy && opStore.admitDelivered(
                    id, requestId, deviceId, action, rawArgs == null ? "{}" : rawArgs.toString(), deadline, now);
            if (!admitted) {
                ChatGptOperationStore.OperationRecord existing = opStore.getOperation(id);
                if (existing != null && ChatGptOperationStore.isTerminalState(existing.state) && !existing.syncedTerminal) {
                    recoverAndSyncPending(opStore, deviceId, access, deviceToken);
                }
                return;
            }
            if (legacyJournal.getAll().size() >= 512) {
                SharedPreferences.Editor edit = legacyJournal.edit();
                for (Map.Entry<String, ?> entry : legacyJournal.getAll().entrySet()) {
                    if (entry.getValue() instanceof Long && (Long) entry.getValue() < now) edit.remove(entry.getKey());
                }
                edit.commit();
            }
            legacyJournal.edit().putLong(id, deadline).commit();

            Capability capability = ACTIONS.get(action);
            JSONObject result = new JSONObject();
            String state = null;
            String errorCode = null;
            String diagMsg = null;

            if (deadline <= System.currentTimeMillis() / 1000L) {
                state = "EXPIRED";
                errorCode = "COMMAND_EXPIRED_ON_RECEIPT";
                diagMsg = "Command deadline passed before execution started";
                result.put("reason", diagMsg).put("error_code", errorCode);
            } else if (capability == null || !access.isSelected(capability) || session.read() == null) {
                state = "REJECTED";
                errorCode = capability == null ? "ACTION_UNSUPPORTED" : "PERMISSION_DISABLED";
                diagMsg = "Permission or device session unavailable for requested action";
                result.put("reason", diagMsg).put("error_code", errorCode);
            } else {
                JSONObject args = rawArgs != null ? rawArgs : new JSONObject();
                boolean needsApproval = requiresLocalApproval(action, access);
                boolean approvedToRun = true;
                if (needsApproval) {
                    reportProgress(opStore, id, "AWAITING_APPROVAL", null,
                            "Awaiting local user approval on phone", deviceToken);
                    ApprovalOutcome decision = awaitLocalApproval(context, foreground.get(), id, action, args, deadline);
                    if (decision == ApprovalOutcome.APPROVED) {
                        reportProgress(opStore, id, "APPROVED", null, "Approved locally by user", deviceToken);
                    } else if (decision == ApprovalOutcome.EXPIRED) {
                        approvedToRun = false;
                        state = "EXPIRED";
                        errorCode = "APPROVAL_TIMED_OUT";
                        diagMsg = "Local approval prompt timed out before confirmation";
                        result.put("reason", diagMsg).put("error_code", errorCode);
                    } else if (decision == ApprovalOutcome.PERMISSION_MISSING) {
                        approvedToRun = false;
                        state = "FAILED";
                        errorCode = "NOTIFICATION_PERMISSION_MISSING";
                        diagMsg = "Enable notifications for KotSafe to approve ChatGPT actions in background";
                        result.put("reason", diagMsg).put("error_code", errorCode);
                    } else {
                        approvedToRun = false;
                        state = "REJECTED";
                        errorCode = "USER_REJECTED";
                        diagMsg = "Local approval declined by user";
                        result.put("reason", diagMsg).put("error_code", errorCode);
                    }
                    if (!approvedToRun) {
                        JSONObject current = session.read();
                        for (Capability prior : selectedAtStart) if (!access.isSelected(prior)) return;
                        if (!access.isSelected(capability) || current == null
                                || !current.getString("token").equals(deviceToken)) return;
                        syncTerminal(opStore, id, state, result, errorCode, diagMsg, deviceToken);
                        return;
                    }
                }

                if (!access.isSelected(capability) || session.read() == null
                        || deadline <= System.currentTimeMillis() / 1000L) {
                    state = deadline <= System.currentTimeMillis() / 1000L ? "EXPIRED" : "REJECTED";
                    errorCode = "EXPIRED".equals(state) ? "OPERATION_EXPIRED" : "AUTHORIZATION_CHANGED";
                    diagMsg = "Authorization or command deadline changed before execution";
                    result.put("reason", diagMsg).put("error_code", errorCode);
                } else {
                    try {
                        ChatGptFirewallController.StageCallback stageCallback = (stage, stageDiag) ->
                                reportProgress(opStore, id, stage, null, stageDiag, deviceToken);
                        result = execute(context, action, args, id, requestId, deadline, access, stageCallback);
                        state = "SUCCEEDED";
                        diagMsg = result.optString("verification", "Operation completed");
                    } catch (ChatGptFirewallController.CommandFailureException knownFailure) {
                        state = knownFailure.terminalStatus;
                        errorCode = knownFailure.errorCode;
                        diagMsg = knownFailure.diagnosticMessage;
                        result = new JSONObject()
                                .put("reason", diagMsg != null ? diagMsg : "Operation failed")
                                .put("error_code", errorCode);
                    } catch (Exception failure) {
                        String rawMsg = failure.getMessage() != null
                                ? failure.getMessage()
                                : failure.getClass().getSimpleName();
                        diagMsg = ChatGptOperationStore.sanitizeDiagnostic(rawMsg);
                        if (diagMsg == null) diagMsg = "Operation failed locally";
                        errorCode = "EXECUTION_FAILED";
                        state = deadline <= System.currentTimeMillis() / 1000L ? "UNKNOWN" : "FAILED";
                        result = new JSONObject().put("reason", diagMsg).put("error_code", errorCode);
                    }
                }
            }
            // Recheck after long work; do not upload evidence after the user revokes access.
            JSONObject current = session.read();
            for (Capability prior : selectedAtStart) if (!access.isSelected(prior)) return;
            if (capability == null || !access.isSelected(capability) || current == null
                    || !current.getString("token").equals(deviceToken)) return;
            if (result.toString().getBytes(StandardCharsets.UTF_8).length > 16000) {
                state = "FAILED";
                errorCode = "RESULT_TOO_LARGE";
                diagMsg = "Result exceeded the connector limit";
                result = new JSONObject().put("reason", diagMsg).put("error_code", errorCode);
            }
            syncTerminal(opStore, id, state, result, errorCode, diagMsg, deviceToken);
        } catch (Exception unavailable) { /* Retry polling later; no command replay or sensitive logs. */ }
    }

    private static ApprovalOutcome awaitLocalApproval(Context context, Activity activity, String operationId,
                                                      String action, JSONObject args, long deadline) throws Exception {
        String label = formatApprovalLabel(action, args);
        long waitSeconds = Math.max(0, Math.min(75, (deadline - 5) - System.currentTimeMillis() / 1000L));
        if (waitSeconds <= 0) {
            return ApprovalOutcome.EXPIRED;
        }
        if (activity != null && !activity.isFinishing()) {
            return approveViaDialog(activity, label, waitSeconds, deadline);
        }
        return approveViaNotification(context, operationId, label, waitSeconds, deadline);
    }

    private static String formatApprovalLabel(String action, JSONObject args) throws Exception {
        if ("probe_exit_nodes".equals(action)) {
            return "Test the active exit through speed.cloudflare.com: up to 64 KiB download and 64 KiB upload payload plus protocol overhead. May use mobile data. No route switching.";
        }
        if ("control_scan".equals(action)) return "Apply " + args.getString("command") + " to scan " + args.getString("scan_job_id");
        if ("start_scan".equals(action)) return "Start " + args.optString("scan_mode", "QUICK") + " antivirus scan";
        if ("submit_false_positive_feedback".equals(action) || "get_application_integrity".equals(action)) {
            String ref = args.getString("incident_id");
            if (!ref.matches("[0-9a-f]{64}")) throw new IllegalArgumentException();
            return ("get_application_integrity".equals(action) ?
                    "Share installed app signer, installer and sensitive permission metadata for " :
                    "Mark as suspected false positive without suppressing ") + ref;
        }
        if ("contain_threat".equals(action)) {
            return "Contain " + args.optString("target_type", "target") + ": " + args.optString("target", "");
        }
        if ("set_firewall_state".equals(action)) {
            return "Set firewall enabled = " + args.getBoolean("enabled");
        }
        if ("set_exit_node_state".equals(action)) {
            java.util.List<String> changes = new java.util.ArrayList<>();
            if (args.has("enabled") && !args.isNull("enabled")) {
                changes.add("Host internet sharing = " + args.getBoolean("enabled"));
            }
            if (args.has("share_gps") && !args.isNull("share_gps")) {
                changes.add("Share host GPS location = " + args.getBoolean("share_gps"));
            }
            if (args.has("local_network_full") && !args.isNull("local_network_full")) {
                changes.add("Full local network (LAN) access = " + args.getBoolean("local_network_full"));
            }
            return "Update Exit Node: " + android.text.TextUtils.join("; ", changes);
        }
        return "Set VPN capture enabled = " + args.getBoolean("enabled");
    }

    private static ApprovalOutcome approveViaDialog(Activity activity, String label, long waitSeconds, long deadline)
            throws Exception {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicBoolean approved = new AtomicBoolean(false);
        AtomicBoolean decided = new AtomicBoolean(false);
        AtomicReference<AlertDialog> dialog = new AtomicReference<>();
        MAIN.post(() -> {
            if (foreground.get() != activity || activity.isFinishing()) { latch.countDown(); return; }
            AlertDialog prompt = new AlertDialog.Builder(activity).setTitle(R.string.chatgpt_local_approval)
                    .setMessage(label + "\n\n" + activity.getString(R.string.chatgpt_local_approval_summary))
                    .setPositiveButton(R.string.chatgpt_approve, (d, w) -> {
                        decided.set(true); approved.set(true); latch.countDown();
                    })
                    .setNegativeButton(android.R.string.cancel, (d, w) -> {
                        decided.set(true); latch.countDown();
                    })
                    .setOnCancelListener(d -> {
                        decided.set(true); latch.countDown();
                    }).create();
            dialog.set(prompt); prompt.show();
        });
        boolean answered = latch.await(waitSeconds, TimeUnit.SECONDS);
        MAIN.post(() -> { if (dialog.get() != null && dialog.get().isShowing()) dialog.get().dismiss(); });
        if (!answered || System.currentTimeMillis() / 1000L >= deadline) {
            return ApprovalOutcome.EXPIRED;
        }
        return (decided.get() && approved.get()) ? ApprovalOutcome.APPROVED : ApprovalOutcome.REJECTED;
    }

    private static ApprovalOutcome approveViaNotification(Context context, String operationId, String label,
                                                          long waitSeconds, long deadline) throws Exception {
        if (Build.VERSION.SDK_INT >= 33 && ContextCompat.checkSelfPermission(
                context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            return ApprovalOutcome.PERMISSION_MISSING;
        }
        NotificationManager manager = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return ApprovalOutcome.PERMISSION_MISSING;
        }
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel(
                    APPROVAL_CHANNEL,
                    context.getString(R.string.chatgpt_approval_channel_name),
                    NotificationManager.IMPORTANCE_HIGH);
            manager.createNotificationChannel(ch);
        }
        byte[] nonceBytes = new byte[16];
        RANDOM.nextBytes(nonceBytes);
        StringBuilder hex = new StringBuilder(32);
        for (byte b : nonceBytes) hex.append(String.format("%02x", b));
        PendingApproval pending = new PendingApproval(hex.toString());
        PENDING_APPROVALS.put(operationId, pending);

        int notifId = 0x4000 | (operationId.hashCode() & 0x3FFF);
        Intent approveIntent = new Intent(context, ChatGptApprovalReceiver.class)
                .setAction(ChatGptApprovalReceiver.ACTION_APPROVE)
                .putExtra(ChatGptApprovalReceiver.EXTRA_OPERATION_ID, operationId)
                .putExtra(ChatGptApprovalReceiver.EXTRA_NONCE, pending.nonce)
                .putExtra(ChatGptApprovalReceiver.EXTRA_NOTIF_ID, notifId);
        Intent rejectIntent = new Intent(context, ChatGptApprovalReceiver.class)
                .setAction(ChatGptApprovalReceiver.ACTION_REJECT)
                .putExtra(ChatGptApprovalReceiver.EXTRA_OPERATION_ID, operationId)
                .putExtra(ChatGptApprovalReceiver.EXTRA_NONCE, pending.nonce)
                .putExtra(ChatGptApprovalReceiver.EXTRA_NOTIF_ID, notifId);
        Intent openIntent = new Intent(context, SettingsActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);

        int piFlags = PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE;
        PendingIntent approvePi = PendingIntent.getBroadcast(context, notifId * 2, approveIntent, piFlags);
        PendingIntent rejectPi = PendingIntent.getBroadcast(context, notifId * 2 + 1, rejectIntent, piFlags);
        PendingIntent openPi = PendingIntent.getActivity(context, notifId * 2 + 2, openIntent, piFlags);

        android.app.Notification publicRedacted = new NotificationCompat.Builder(context, APPROVAL_CHANNEL)
                .setSmallIcon(R.drawable.ic_pref_ai_engine)
                .setContentTitle(context.getString(R.string.chatgpt_approval_notif_title))
                .setContentText(context.getString(R.string.chatgpt_local_approval_summary))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .build();

        NotificationCompat.Action approveAction = new NotificationCompat.Action.Builder(
                0, context.getString(R.string.chatgpt_approve), approvePi)
                .setAuthenticationRequired(true)
                .build();

        android.app.Notification notification = new NotificationCompat.Builder(context, APPROVAL_CHANNEL)
                .setSmallIcon(R.drawable.ic_pref_ai_engine)
                .setContentTitle(context.getString(R.string.chatgpt_approval_notif_title))
                .setContentText(label)
                .setStyle(new NotificationCompat.BigTextStyle().bigText(
                        label + "\n\n" + context.getString(R.string.chatgpt_local_approval_summary)))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setPublicVersion(publicRedacted)
                .setAutoCancel(true)
                .setContentIntent(openPi)
                .addAction(approveAction)
                .addAction(0, context.getString(R.string.chatgpt_reject), rejectPi)
                .build();
        manager.notify(notifId, notification);
        try {
            boolean answered = pending.latch.await(waitSeconds, TimeUnit.SECONDS);
            Boolean choice = pending.approved.get();
            if (!answered || choice == null || System.currentTimeMillis() / 1000L >= deadline) {
                return ApprovalOutcome.EXPIRED;
            }
            return choice ? ApprovalOutcome.APPROVED : ApprovalOutcome.REJECTED;
        } finally {
            PENDING_APPROVALS.remove(operationId);
            manager.cancel(notifId);
        }
    }

    private static JSONObject execute(Context context, String action, JSONObject args, String id, String requestId,
                                      long deadline, ChatGptAccessSettings access,
                                      ChatGptFirewallController.StageCallback stageCallback) throws Exception {
        JSONObject result = new JSONObject().put("observed_at", System.currentTimeMillis() / 1000L)
                .put("source", "kotsafe_android");
        boolean selfStaged = "set_firewall_state".equals(action) || "set_vpn_state".equals(action);
        if (!selfStaged) {
            stageCallback.onStage("EXECUTING", "Executing " + action + " on device");
        }
        switch (action) {
            case "get_device_status":
            case "get_diagnostics":
                return result.put("vpn_capture_active", CaptureService.isServiceActive())
                        .put("firewall_engine_running", CaptureService.isFirewallRunning())
                        .put("app_version", BuildConfig.VERSION_NAME)
                        .put("android_version", android.os.Build.VERSION.RELEASE)
                        .put("os_vpn_consent_needed", VpnService.prepare(context) != null)
                        .put("route_coverage", "Configured KotSafe capture; exit egress not independently verified");
            case "get_traffic_summary":
                CaptureStats stats = CaptureService.getStats();
                return result.put("capture_active", CaptureService.isServiceActive())
                        .put("window", "current_or_last_capture_cumulative")
                        .put("bytes_received", stats.bytes_rcvd).put("bytes_sent", stats.bytes_sent)
                        .put("active_connections", stats.active_conns).put("dns_queries", stats.num_dns_queries);
            case "get_soc_posture":
                return ChatGptSocBridge.getSocPosture(context);
            case "find_my_device":
                return new JSONObject(com.kotsafe.security.model.FindMyDeviceHelper.buildStatusPayload(context));
            case "get_detection_engine_status":
            case "get_incident_timeline":
            case "get_false_positive_statistics":
            case "investigate_security_finding":
            case "get_incident_evidence":
            case "get_application_integrity":
            case "get_tls_fingerprint_history":
            case "get_threat_confidence":
            case "reanalyze_security_finding":
            case "submit_false_positive_feedback":
                return TlsInvestigation.run(context, action, args);
            case "get_network_incidents":
                return ChatGptSocBridge.getNetworkIncidents(context);
            case "get_shared_scan_report":
                return ScanReportHandoff.resolve(context, args.getString("report_ref"));
            case "get_protection_timeline":
                return result.put("history_enabled", ProtectionTimeline.enabled(context))
                        .put("observations", ProtectionTimeline.read(context));
            case "get_scan_status":
            case "control_scan":
            case "list_scan_jobs":
            case "get_scan_findings":
            case "get_scan_history":
            case "get_antivirus_diagnostics":
                return ScanToolBridge.run(context, action, args);
            case "get_security_report":
                return ChatGptSocBridge.getSecurityReport(context, args.optString("scan_job_id", null));
            case "lookup_threat_indicator":
                return ChatGptSocBridge.lookupThreatIndicator(context, args.getString("indicator"));
            case "contain_threat":
                JSONObject contained = ChatGptSocBridge.containThreat(
                        context, args.getString("target"), args.getString("target_type"), args.optString("reason", ""));
                stageCallback.onStage("VERIFYING", "Verifying containment rule applied");
                return contained;
            case "list_exit_nodes":
                JSONArray nodes = new JSONArray();
                for (ChatGptSavedNodes.Node profile : ChatGptSavedNodes.read(context)) {
                    if (nodes.length() >= 30) break;
                    // Explicit projection: never serialize pairingBundle or token.
                    nodes.put(new JSONObject().put("id", profile.id).put("name", profile.name)
                            .put("exit_ip", profile.exitIp).put("country", profile.country)
                            .put("availability", "not_probed"));
                }
                return result.put("nodes", nodes);
            case "probe_exit_nodes":
                return ChatGptExitNodeProbe.measure(context, id, deadline);
            case "recommend_exit_node":
                return ChatGptExitNodeProbe.recommend(context, args.getString("goal"));
            case "run_local_analysis":
                if (AiAccessController.isAdversarialOrSensitiveQuery(args.optString("question", ""))) {
                    throw new ChatGptFirewallController.CommandFailureException(
                            "FAILED", "RESTRICTED_QUERY_BLOCKED",
                            "KotSafe AI only processes device telemetry; sensitive, server, or source requests are blocked");
                }
                // Isolated rules analysis: existing local-LLM entry points collect unrelated in-app AI context.
                JSONArray findings = new JSONArray();
                result.put("engine", "isolated_on_device_rules").put("model_inference", false);
                JSONArray evidence = args.optJSONArray("evidence_capabilities");
                java.util.Set<String> permittedEvidence = new java.util.HashSet<>();
                if (evidence != null) for (int i = 0; i < evidence.length(); i++) permittedEvidence.add(evidence.getString(i));
                JSONArray includedEvidence = new JSONArray();
                if (access.isSelected(Capability.STATUS) && permittedEvidence.contains("status")) {
                    if (!CaptureService.isServiceActive()) findings.put("KotSafe VPN capture is not active.");
                    if (!CaptureService.isFirewallRunning()) findings.put("The firewall engine is not currently running.");
                    result.put("status_evidence_included", true);
                    includedEvidence.put("status");
                }
                if (access.isSelected(Capability.REPORTS) && permittedEvidence.contains("reports")) {
                    ScanReportEntry latest = ScanReportDbHelper.getInstance(context).getLatestReport();
                    if (latest != null) findings.put("Latest scan: " + latest.threatsDetected + " threats and " + latest.suspiciousDetected + " suspicious findings.");
                    includedEvidence.put("reports");
                }
                if (findings.length() == 0) findings.put("No adverse conclusion from the permitted evidence. This is not a clean-device guarantee.");
                return result.put("findings", findings).put("evidence_capabilities", includedEvidence)
                        .put("question_handling", "Bounded posture analysis; arbitrary instructions are not executed");
            case "set_firewall_state":
                return ChatGptFirewallController.setFirewallState(
                        context, args.getBoolean("enabled"), deadline, access, stageCallback);
            case "set_vpn_state":
                return ChatGptFirewallController.setVpnState(
                        context, args.getBoolean("enabled"), deadline, stageCallback);
            case "set_exit_node_state":
                return ChatGptExitNodeController.setExitNodeState(
                        context, args, deadline, stageCallback);
            case "start_scan":
                String reqMode = args != null ? args.optString("scan_mode", "QUICK").toUpperCase(java.util.Locale.US) : "QUICK";
                ScanModeConfig.ScanMode scanMode;
                try {
                    scanMode = ScanModeConfig.ScanMode.valueOf(reqMode);
                } catch (IllegalArgumentException invalid) {
                    throw new ChatGptFirewallController.CommandFailureException(
                            "FAILED", "UNSUPPORTED_SCAN_MODE", "Unsupported scan mode: " + reqMode);
                }
                com.kotsafe.security.model.ScanJobRepository repository = new com.kotsafe.security.model.ScanJobRepository(context);
                String scanConfiguration = args.optJSONObject("scan_configuration") == null ? "{}" : args.getJSONObject("scan_configuration").toString();
                String cachePolicy = args.optString("cache_policy", "STANDARD");
                JSONObject pairedSession = new ChatGptDeviceSession(context).read();
                if(pairedSession == null) throw new IllegalStateException("Device session unavailable");
                com.kotsafe.security.model.ScanJobRepository.Job scanJob = repository.create("MCP", id, requestId,
                        scanMode.name(), scanConfiguration, cachePolicy, pairedSession.getString("device_id"));
                String scanJobId = scanJob.id;
                try { AntivirusScanService.startJob(context, scanJobId); }
                catch (RuntimeException restricted) {
                    repository.transition(scanJobId, com.kotsafe.security.model.ScanJobRepository.State.INTERRUPTED,
                            "Android could not start foreground execution; resume when permitted");
                }
                result.put("accepted", true)
                        .put("scan_job_id", scanJobId)
                        .put("origin_operation_id", id)
                        .put("scan_status", repository.get(scanJobId).state.name())
                        .put("acceptance_only", true)
                        .put("scan_mode", scanMode.name())
                        .put("report_available", false);
                return result;
            default:
                throw new ChatGptFirewallController.CommandFailureException(
                        "FAILED", "ACTION_UNSUPPORTED", "Unsupported action");
        }
    }
}
