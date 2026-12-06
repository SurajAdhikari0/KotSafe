package com.kotsafe.security.ai;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.Handler;
import android.os.Looper;
import androidx.appcompat.app.AlertDialog;
import androidx.preference.PreferenceManager;

import com.kotsafe.security.BuildConfig;
import com.kotsafe.security.CaptureHelper;
import com.kotsafe.security.CaptureService;
import com.kotsafe.security.R;
import com.kotsafe.security.ai.ChatGptAccessSettings.Capability;
import com.kotsafe.security.model.CaptureSettings;
import com.kotsafe.security.model.CaptureStats;
import com.kotsafe.security.model.KotSafeUserManager;
import com.kotsafe.security.model.Prefs;
import com.kotsafe.security.model.ScanModeConfig;
import com.kotsafe.security.model.ScanReportDbHelper;
import com.kotsafe.security.model.ScanReportEntry;
import com.kotsafe.security.services.AntivirusScanService;
import com.kotsafe.security.model.AntivirusScanEngine;

import org.json.JSONArray;
import org.json.JSONObject;
import java.lang.ref.WeakReference;
import java.util.LinkedHashMap;
import java.util.Map;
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
    private static final Map<String, Capability> ACTIONS = new LinkedHashMap<>();
    static {
        ACTIONS.put("get_device_status", Capability.STATUS);
        ACTIONS.put("get_traffic_summary", Capability.TRAFFIC);
        ACTIONS.put("run_local_analysis", Capability.LOCAL_AI);
        ACTIONS.put("get_security_report", Capability.REPORTS);
        ACTIONS.put("get_diagnostics", Capability.DIAGNOSTICS);
        ACTIONS.put("list_exit_nodes", Capability.EXIT_NODES);
        ACTIONS.put("set_firewall_state", Capability.FIREWALL);
        ACTIONS.put("set_vpn_state", Capability.VPN);
        ACTIONS.put("start_scan", Capability.SCANS);
        ACTIONS.put("probe_exit_nodes", Capability.EXIT_NODES);
        ACTIONS.put("recommend_exit_node", Capability.EXIT_NODES);
    }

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
            task = EXECUTOR.scheduleWithFixedDelay(ChatGptDeviceAgent::tick, 0, 30, TimeUnit.SECONDS);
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

    public static void refresh() {
        if (ChatGptDeviceSession.isConfigured()) EXECUTOR.execute(ChatGptDeviceAgent::tick);
    }

    public interface Completion { void done(boolean success); }

    public static void enroll(Context context, String code, Completion completion) {
        String uid = KotSafeUserManager.getUid(context);
        com.google.firebase.auth.FirebaseUser user = com.google.firebase.auth.FirebaseAuth.getInstance().getCurrentUser();
        if (user == null || !KotSafeUserManager.isUserAuthenticated(context)) {
            MAIN.post(() -> completion.done(false));
            return;
        }
        user.getIdToken(true).addOnSuccessListener(identity -> EXECUTOR.execute(() -> {
            boolean success = false;
            try {
                if (!code.matches("[A-Za-z0-9_-]{43}") || !KotSafeUserManager.isUserAuthenticated(context))
                    throw new IllegalStateException("Invalid enrollment");
                String firebaseToken = identity.getToken();
                if (firebaseToken == null || firebaseToken.isEmpty()) throw new IllegalStateException("Missing identity token");
                JSONObject result = post("/agent/enroll", new JSONObject().put("code", code), firebaseToken);
                if (!uid.equals(KotSafeUserManager.getUid(context))) throw new IllegalStateException("Account changed");
                new ChatGptDeviceSession(context).save(result);
                success = true;
            } catch (Exception unavailable) { /* Never log pairing code, token, or server body. */ }
            final boolean accepted = success;
            MAIN.post(() -> completion.done(accepted));
        })).addOnFailureListener(failure -> MAIN.post(() -> completion.done(false)));
    }

    public static void disconnect(Context context, Completion completion) {
        ChatGptDeviceSession session = new ChatGptDeviceSession(context);
        JSONObject stored;
        try { stored = session.read(); } catch (Exception failure) { stored = null; }
        session.clear(); // Local denial is immediate, including when the server is unavailable.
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
            if (!response.isSuccessful() || response.body() == null) throw new IllegalStateException("Connector unavailable");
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

    private static void tick() {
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
            JSONObject poll = post("/agent/poll", new JSONObject().put("permissions", permissions)
                    .put("supported_actions", new JSONArray(ACTIONS.keySet())), credentials.getString("token"));
            JSONObject command = poll.optJSONObject("command");
            if (command == null) return;
            String id = command.getString("operation_id");
            String action = command.getString("action");
            long deadline = command.getLong("expires_at");
            if (!id.matches("[a-f0-9]{32}")) return;
            Capability capability = ACTIONS.get(action);
            JSONObject result;
            String state;
            SharedPreferences journal = context.getSharedPreferences("chatgpt_operation_journal", Context.MODE_PRIVATE);
            // One delivered command is never re-executed after restart or a lost acknowledgement.
            if (journal.contains(id)) {
                state = "UNKNOWN";
                result = new JSONObject().put("reason", "Previously admitted command; not replayed");
            } else if (capability == null || !access.isSelected(capability)
                    || deadline <= System.currentTimeMillis() / 1000L || session.read() == null) {
                state = "DENIED"; result = new JSONObject().put("reason", "Permission, session or deadline unavailable");
            } else {
                if (journal.getAll().size() >= 512) {
                    SharedPreferences.Editor edit = journal.edit();
                    for (Map.Entry<String, ?> entry : journal.getAll().entrySet()) {
                        if (entry.getValue() instanceof Long && (Long) entry.getValue() < System.currentTimeMillis() / 1000L)
                            edit.remove(entry.getKey());
                    }
                    edit.commit();
                    if (journal.getAll().size() >= 512) return;
                }
                if (!journal.edit().putLong(id, deadline).commit()) return;
                boolean mutation = action.equals("set_firewall_state") || action.equals("set_vpn_state") || action.equals("start_scan");
                boolean needsApproval = mutation || action.equals("probe_exit_nodes");
                JSONObject args = command.getJSONObject("parameters");
                if (needsApproval && (activity == null || !approve(activity, action, args, deadline))) {
                    state = "DENIED"; result = new JSONObject().put("reason", "Local approval declined or expired");
                } else if (!access.isSelected(capability) || session.read() == null
                        || deadline <= System.currentTimeMillis() / 1000L) {
                    state = "DENIED"; result = new JSONObject().put("reason", "Authorization changed");
                } else {
                    try {
                        result = execute(context, action, args, id, deadline, access);
                        state = "SUCCEEDED";
                    } catch (Exception failure) {
                        result = new JSONObject().put("reason", "Operation failed or requires device permissions; inspect KotSafe locally");
                        state = mutation ? "UNKNOWN" : "FAILED";
                    }
                }
            }
            // Recheck after long work; do not upload evidence after the user revokes access.
            JSONObject current = session.read();
            for (Capability prior : selectedAtStart) if (!access.isSelected(prior)) return;
            if (capability == null || !access.isSelected(capability) || current == null
                    || !current.getString("token").equals(credentials.getString("token"))) return;
            if (result.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 16000) {
                state = "FAILED"; result = new JSONObject().put("reason", "Result exceeded the connector limit");
            }
            post("/agent/result", new JSONObject().put("operation_id", id).put("status", state)
                    .put("data", result), credentials.getString("token"));
        } catch (Exception unavailable) { /* Retry polling later; no command replay or sensitive logs. */ }
    }

    private static boolean approve(Activity activity, String action, JSONObject args, long deadline) throws Exception {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicBoolean approved = new AtomicBoolean(false);
        AtomicReference<AlertDialog> dialog = new AtomicReference<>();
        String label = action.equals("probe_exit_nodes") ? "Test the active exit through speed.cloudflare.com: up to 64 KiB download and 64 KiB upload payload plus protocol overhead. May use mobile data. No route switching." :
                action.equals("start_scan") ? "Start a quick antivirus scan" :
                (action.equals("set_firewall_state") ? "Set firewall enabled = " : "Set VPN capture enabled = ") + args.getBoolean("enabled");
        MAIN.post(() -> {
            if (foreground.get() != activity || activity.isFinishing()) { latch.countDown(); return; }
            AlertDialog prompt = new AlertDialog.Builder(activity).setTitle(R.string.chatgpt_local_approval)
                    .setMessage(label + "\n\n" + activity.getString(R.string.chatgpt_local_approval_summary))
                    .setPositiveButton(R.string.chatgpt_approve, (d, w) -> { approved.set(true); latch.countDown(); })
                    .setNegativeButton(android.R.string.cancel, (d, w) -> latch.countDown())
                    .setOnCancelListener(d -> latch.countDown()).create();
            dialog.set(prompt); prompt.show();
        });
        long wait = Math.max(0, Math.min(45, deadline - System.currentTimeMillis() / 1000L));
        boolean answered = latch.await(wait, TimeUnit.SECONDS);
        MAIN.post(() -> { if (dialog.get() != null && dialog.get().isShowing()) dialog.get().dismiss(); });
        return answered && approved.get() && foreground.get() == activity && !activity.isFinishing()
                && System.currentTimeMillis() / 1000L < deadline;
    }

    private static JSONObject execute(Context context, String action, JSONObject args, String id,
                                      long deadline, ChatGptAccessSettings access) throws Exception {
        JSONObject result = new JSONObject().put("observed_at", System.currentTimeMillis() / 1000L)
                .put("source", "kotsafe_android");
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
            case "get_security_report":
                ScanReportEntry report = ScanReportDbHelper.getInstance(context).getLatestReport();
                if (report == null) return result.put("report_available", false);
                return result.put("report_available", true).put("report_timestamp_ms", report.timestamp)
                        .put("security_score", report.securityScore).put("threats_detected", report.threatsDetected)
                        .put("suspicious_detected", report.suspiciousDetected).put("packages_scanned", report.packagesScanned);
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
                boolean enabled = args.getBoolean("enabled");
                if (!CaptureService.isServiceActive()) throw new IllegalStateException("Start VPN locally first");
                PreferenceManager.getDefaultSharedPreferences(context).edit().putBoolean(Prefs.PREF_FIREWALL, enabled).commit();
                CaptureService.setFirewallEnabled(enabled);
                if (CaptureService.isFirewallRunning() != enabled) throw new IllegalStateException("State verification failed");
                return result.put("firewall_engine_running", CaptureService.isFirewallRunning())
                        .put("verification", "Engine-reported state; packet enforcement not independently tested");
            case "set_vpn_state":
                boolean start = args.getBoolean("enabled");
                if (start != CaptureService.isServiceActive()) {
                    if (start) {
                        if (VpnService.prepare(context) != null) throw new IllegalStateException("VPN consent required");
                        MAIN.post(() -> {
                            try {
                                if (new ChatGptAccessSettings(context).isSelected(Capability.VPN)
                                        && new ChatGptDeviceSession(context).isPaired())
                                    new CaptureHelper(context).startCapture(new CaptureSettings(context,
                                            PreferenceManager.getDefaultSharedPreferences(context)));
                            } catch (RuntimeException unavailable) { /* State verification below fails closed. */ }
                        });
                    } else MAIN.post(() -> {
                        try {
                            if (new ChatGptAccessSettings(context).isSelected(Capability.VPN)
                                    && new ChatGptDeviceSession(context).isPaired()) CaptureService.stopService();
                        } catch (RuntimeException unavailable) { /* State verification below reports unknown. */ }
                    });
                    for (int i = 0; i < 30 && start != CaptureService.isServiceActive(); i++) Thread.sleep(500);
                }
                if (start != CaptureService.isServiceActive()) throw new IllegalStateException("VPN state not confirmed");
                return result.put("vpn_capture_active", CaptureService.isServiceActive())
                        .put("verification", "Capture service state; exit egress not independently verified");
            case "start_scan":
                CountDownLatch completed = new CountDownLatch(1);
                AtomicBoolean succeeded = new AtomicBoolean(false);
                AntivirusScanService.ScanServiceListener listener = new AntivirusScanService.ScanServiceListener() {
                    public void onPhaseChanged(String phase, int progress) {}
                    public void onFileProgress(String file, int current, int total) {}
                    public void onScanCompleted(AntivirusScanEngine.ScanResult scan) {}
                    public void onScanCompleted(String request, AntivirusScanEngine.ScanResult scan) {
                        if (id.equals(request)) { succeeded.set(scan != null); completed.countDown(); }
                    }
                };
                AntivirusScanService.registerListener(listener);
                try {
                    AntivirusScanService.startScan(context, ScanModeConfig.ScanMode.QUICK, id);
                    if (!completed.await(Math.max(0, Math.min(60, deadline - System.currentTimeMillis() / 1000L)), TimeUnit.SECONDS)
                            || !succeeded.get()) throw new IllegalStateException("Scan completion not confirmed");
                    return result.put("scan_completed", true);
                } finally { AntivirusScanService.unregisterListener(listener); }
            default:
                throw new IllegalArgumentException("Unsupported action");
        }
    }
}
