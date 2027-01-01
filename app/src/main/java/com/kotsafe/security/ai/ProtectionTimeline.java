package com.kotsafe.security.ai;

import android.content.Context;
import android.content.SharedPreferences;
import com.kotsafe.security.CaptureService;
import com.kotsafe.security.model.KotSafeUserManager;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Locally retained observations for the account that explicitly enabled history. */
public final class ProtectionTimeline {
    private ProtectionTimeline() {}

    private static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences("chatgpt_protection_timeline", Context.MODE_PRIVATE);
    }

    public static synchronized boolean enabled(Context context) {
        String owner = prefs(context).getString("owner", "");
        return !owner.isEmpty() && owner.equals(KotSafeUserManager.getUid(context));
    }

    public static synchronized void enable(Context context) {
        String uid = KotSafeUserManager.getUid(context);
        if (uid == null || uid.isEmpty()) return;
        prefs(context).edit().clear().putString("owner", uid).apply();
        record(context, CaptureService.isServiceActive(), CaptureService.isFirewallRunning());
    }

    public static synchronized void clear(Context context) {
        prefs(context).edit().clear().apply();
    }

    static synchronized JSONArray read(Context context) throws JSONException {
        return enabled(context) ? new JSONArray(prefs(context).getString("events", "[]")) : new JSONArray();
    }

    public static synchronized void record(Context context, boolean capture, boolean firewall) {
        if (!enabled(context)) return;
        try {
            JSONArray events = read(context);
            JSONObject last = events.optJSONObject(events.length() - 1);
            if (last != null && last.getBoolean("vpn_capture_active") == capture
                    && last.getBoolean("firewall_engine_running") == firewall) return;
            while (events.length() >= 64) events.remove(0);
            events.put(new JSONObject().put("observed_at", System.currentTimeMillis() / 1000L)
                    .put("vpn_capture_active", capture).put("firewall_engine_running", firewall));
            prefs(context).edit().putString("events", events.toString()).apply();
        } catch (JSONException ignored) {
            // A damaged history must never interrupt packet capture.
        }
    }
}
