package com.kotsafe.security.ai;

import android.content.Context;
import android.content.SharedPreferences;
import androidx.preference.PreferenceManager;
import com.kotsafe.security.CaptureService;
import com.kotsafe.security.model.KotSafeUserManager;
import com.kotsafe.security.p2p.GatewayPreferenceKeys;
import com.kotsafe.security.p2p.GatewayProfileManager;
import com.kotsafe.security.p2p.GatewayTelemetry;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import okhttp3.ConnectionPool;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;

/** Fixed HTTPS test target, mandatory SOCKS path, no fallback to a direct connection. */
public final class ChatGptExitNodeProbe {
    private static final int PAYLOAD = 65536;
    private static final String TARGET = "https://speed.cloudflare.com";
    private static final OkHttpClient CLIENT = new OkHttpClient.Builder()
            .proxy(new Proxy(Proxy.Type.SOCKS, new InetSocketAddress("127.0.0.1", 8095)))
            .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
            .connectTimeout(2, TimeUnit.SECONDS).readTimeout(3, TimeUnit.SECONDS)
            .writeTimeout(3, TimeUnit.SECONDS).callTimeout(4, TimeUnit.SECONDS)
            .connectionPool(new ConnectionPool(0, 1, TimeUnit.SECONDS)).build();

    private ChatGptExitNodeProbe() {}

    private static SharedPreferences cache(Context context) {
        return context.getSharedPreferences("chatgpt_exit_measurements", Context.MODE_PRIVATE);
    }

    private static String owner(Context context) {
        if (!KotSafeUserManager.isUserAuthenticated(context)) throw new IllegalStateException("Sign in first");
        return KotSafeUserManager.getUid(context);
    }

    private static void check(Context context, String account, String node, String exitIp, long deadline) throws Exception {
        SharedPreferences preferences = PreferenceManager.getDefaultSharedPreferences(context);
        if (System.currentTimeMillis() / 1000L >= deadline
                || !account.equals(owner(context))
                || !new ChatGptDeviceSession(context).isPaired()
                || !new ChatGptAccessSettings(context).isSelected(ChatGptAccessSettings.Capability.EXIT_NODES)
                || !CaptureService.isServiceActive()
                || !preferences.getBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, false)
                || !node.equals(GatewayProfileManager.getActiveProfileId(context))
                || !exitIp.equals(GatewayTelemetry.getInstance().getExitNodeIp())) {
            throw new IllegalStateException("Probe permission, route or deadline changed");
        }
        boolean stillPermitted = false;
        for (ChatGptSavedNodes.Node saved : ChatGptSavedNodes.read(context)) if (saved.id.equals(node)) stillPermitted = true;
        if (!stillPermitted) throw new IllegalStateException("Saved node no longer permitted");
    }

    private static long transfer(Request request, int responseBytes, long deadline, String token) throws Exception {
        long remaining = deadline - System.currentTimeMillis() / 1000L;
        if (remaining <= 0) throw new IOException("Probe deadline expired");
        OkHttpClient client = CLIENT.newBuilder().callTimeout(Math.min(4, remaining), TimeUnit.SECONDS).build();
        long started = System.nanoTime();
        Request authorized = request.newBuilder().header("Authorization", "Bearer " + token).build();
        try (Response response = client.newCall(authorized).execute()) {
            if (response.code() == 401 || response.code() == 403 || response.code() == 429)
                throw new IllegalStateException("Measurement authorization rejected; no automatic retry");
            if (response.code() != 200 || response.body() == null) throw new IOException("Probe endpoint unavailable");
            if (responseBytes >= 0) ChatGptProbeIO.readExact(response.body().byteStream(), responseBytes);
            else ChatGptProbeIO.readBounded(response.body().byteStream(), 1024);
        }
        return Math.max(1, System.nanoTime() - started);
    }

    public static JSONObject measure(Context context, String operationId, long commandDeadline) throws Exception {
        String account = owner(context);
        long now = System.currentTimeMillis() / 1000L;
        long deadline = Math.min(commandDeadline, now + 30);
        String active = GatewayProfileManager.getActiveProfileId(context);
        ChatGptSavedNodes.Node selected = null;
        for (ChatGptSavedNodes.Node node : ChatGptSavedNodes.read(context)) if (node.id.equals(active)) selected = node;
        if (selected == null) throw new IllegalStateException("Select an eligible saved exit locally first");
        String exitIp = GatewayTelemetry.getInstance().getExitNodeIp();
        if (exitIp.isEmpty()) throw new IllegalStateException("Exit IP has not been observed");
        check(context, account, active, exitIp, deadline);
        SharedPreferences state = cache(context);
        long last = state.getLong("attempt:" + account, 0);
        if (now - last < 60) throw new IllegalStateException("A probe was attempted less than a minute ago");
        if (!state.edit().putLong("attempt:" + account, now).commit()) throw new IOException("Cannot persist probe budget");
        String token = ChatGptDeviceAgent.measurementToken(context, operationId, exitIp);
        List<Double> rtts = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            check(context, account, active, exitIp, deadline);
            try {
                long elapsed = transfer(new Request.Builder().url(TARGET + "/__down?bytes=0").build(), 0, deadline, token);
                rtts.add(elapsed / 1_000_000.0);
            } catch (IOException failure) { /* A failed request is counted; no invented latency. */ }
        }
        if (rtts.size() < 3) throw new IOException("Not enough successful HTTPS probes");
        double jitter = 0;
        for (int i = 1; i < rtts.size(); i++) jitter += Math.abs(rtts.get(i) - rtts.get(i-1));
        jitter /= rtts.size() - 1;
        Collections.sort(rtts);
        int middle = rtts.size()/2;
        double median = rtts.size()%2 == 0 ? (rtts.get(middle-1)+rtts.get(middle))/2 : rtts.get(middle);
        check(context, account, active, exitIp, deadline);
        long down = transfer(new Request.Builder().url(TARGET + "/__down?bytes=" + PAYLOAD).build(), PAYLOAD, deadline, token);
        check(context, account, active, exitIp, deadline);
        long up = transfer(new Request.Builder().url(TARGET + "/__up?bytes=" + PAYLOAD)
                .post(RequestBody.create(MediaType.get("application/octet-stream"), new byte[PAYLOAD])).build(), -1, deadline, token);
        check(context, account, active, exitIp, deadline);
        ChatGptExitNodeRanker.Sample sample = new ChatGptExitNodeRanker.Sample(active, exitIp,
                System.currentTimeMillis()/1000L, 5, rtts.size(), median, jitter,
                PAYLOAD * 8000.0 / down, PAYLOAD * 8000.0 / up);
        if (!sample.eligible(System.currentTimeMillis()/1000L)) throw new IOException("Invalid probe measurements");
        JSONObject record = encode(sample);
        JSONObject records = new JSONObject(state.getString("samples:" + account, "{}"));
        records.put(active, record);
        HashSet<String> permitted = new HashSet<>();
        for (ChatGptSavedNodes.Node node : ChatGptSavedNodes.read(context)) permitted.add(node.id);
        List<String> keys = new ArrayList<>(); records.keys().forEachRemaining(keys::add);
        for (String key : keys) {
            if (!permitted.contains(key) || now - records.getJSONObject(key).optLong("observed_at") > 3600) records.remove(key);
        }
        if (!state.edit().putString("samples:" + account, records.toString()).commit()) throw new IOException("Cannot persist measurement");
        return record.put("payload_bytes_download", PAYLOAD).put("payload_bytes_upload", PAYLOAD)
                .put("endpoint", TARGET).put("measurement", "HTTPS round-trip and small-payload goodput, including connection setup")
                .put("maximum_capacity_test", false).put("route_changed_by_probe", false)
                .put("exit_ip_source", "Existing KotSafe gateway telemetry; egress IP not independently verified");
    }

    private static JSONObject encode(ChatGptExitNodeRanker.Sample sample) throws Exception {
        return new JSONObject().put("node_id", sample.nodeId).put("exit_ip", sample.exitIp)
                .put("observed_at", sample.observedAt).put("attempts", sample.attempts).put("successes", sample.successes)
                .put("https_round_trip_median_ms", sample.medianMs).put("https_jitter_ms", sample.jitterMs)
                .put("https_request_failure_fraction", 1 - sample.successes / (double) sample.attempts)
                .put("download_goodput_mbps", sample.downloadMbps).put("upload_goodput_mbps", sample.uploadMbps);
    }

    public static JSONObject recommend(Context context, String goal) throws Exception {
        String account = owner(context);
        JSONObject records = new JSONObject(cache(context).getString("samples:" + account, "{}"));
        List<ChatGptSavedNodes.Node> nodes = ChatGptSavedNodes.read(context);
        HashSet<String> allowed = new HashSet<>();
        Map<String, ChatGptSavedNodes.Node> byId = new HashMap<>();
        List<ChatGptExitNodeRanker.Sample> samples = new ArrayList<>();
        for (ChatGptSavedNodes.Node node : nodes) {
            allowed.add(node.id); byId.put(node.id, node);
            JSONObject sample = records.optJSONObject(node.id);
            if (sample == null || (!node.exitIp.isEmpty() && !node.exitIp.equals(sample.optString("exit_ip")))) continue;
            try {
                samples.add(new ChatGptExitNodeRanker.Sample(node.id, sample.getString("exit_ip"), sample.getLong("observed_at"),
                        sample.getInt("attempts"), sample.getInt("successes"), sample.getDouble("https_round_trip_median_ms"),
                        sample.getDouble("https_jitter_ms"), sample.getDouble("download_goodput_mbps"), sample.getDouble("upload_goodput_mbps")));
            } catch (org.json.JSONException invalid) { /* Invalid cache entries do not become evidence. */ }
        }
        List<ChatGptExitNodeRanker.Ranked> ranked = ChatGptExitNodeRanker.rank(samples, allowed,
                System.currentTimeMillis()/1000L, goal);
        JSONArray ranking = new JSONArray();
        for (ChatGptExitNodeRanker.Ranked node : ranked) {
            if (ranking.length() >= 5) break;
            ranking.put(encode(node.sample).put("name", byId.get(node.sample.nodeId).name).put("score", node.score));
        }
        return new JSONObject().put("goal", goal).put("ranking", ranking)
                .put("recommended_node_id", ranked.isEmpty() ? JSONObject.NULL : ranked.get(0).sample.nodeId)
                .put("evidence", ranked.isEmpty() ? "insufficient_fresh_measurements" : "recent_bounded_https_probes")
                .put("max_sample_age_seconds", ChatGptExitNodeRanker.FRESHNESS_SECONDS).put("route_changed_by_probe", false)
                .put("fresh_candidate_count", ranked.size()).put("permitted_saved_node_count", nodes.size())
                .put("comparison", ranked.size() == 1 ? "single_measured_candidate_only" : "eligible_measured_candidates")
                .put("policy", "Gaming: latency/reliability/jitter/goodput weights 0.45/0.25/0.20/0.10. Download: goodput/reliability/latency 0.65/0.20/0.15. Bounds: 1000ms latency, 200ms jitter, 50Mbps goodput.")
                .put("limitation", "Only previously tested, currently permitted saved nodes; limited sample sizes, no capacity or current availability guarantee");
    }
}
