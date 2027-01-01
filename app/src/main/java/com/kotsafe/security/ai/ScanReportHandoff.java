package com.kotsafe.security.ai;

import android.content.Context;
import android.content.SharedPreferences;
import com.kotsafe.security.model.ScanReportEntry;
import java.util.UUID;
import org.json.JSONObject;

/** One expiring report reference per pairing. Only the Reports action can resolve it. */
public final class ScanReportHandoff {
    private ScanReportHandoff() {}

    private static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences("chatgpt_report_handoff", Context.MODE_PRIVATE);
    }

    public static synchronized void clear(Context context) {
        prefs(context).edit().clear().apply();
    }

    public static synchronized String create(Context context, ScanReportEntry report) throws Exception {
        JSONObject session = new ChatGptDeviceSession(context).read();
        if (session == null || !new ChatGptAccessSettings(context).isSelected(ChatGptAccessSettings.Capability.REPORTS))
            throw new IllegalStateException("Connect ChatGPT and allow Reports first");
        String ref = UUID.randomUUID().toString();
        prefs(context).edit().clear().putString("ref", ref).putString("device", session.getString("device_id"))
                .putLong("expires", System.currentTimeMillis() + 600000L)
                .putString("report", ChatGptSocBridge.scanCounts(report).toString()).apply();
        return ref;
    }

    static synchronized JSONObject resolve(Context context, String ref) throws Exception {
        SharedPreferences p = prefs(context);
        JSONObject session = new ChatGptDeviceSession(context).read();
        if (session == null || !new ChatGptAccessSettings(context).isSelected(ChatGptAccessSettings.Capability.REPORTS)
                || !session.getString("device_id").equals(p.getString("device", ""))
                || System.currentTimeMillis() >= p.getLong("expires", 0)
                || !ref.equals(p.getString("ref", ""))) throw new IllegalStateException("Report reference unavailable");
        return new JSONObject(p.getString("report", "{}")).put("report_ref", ref);
    }
}
