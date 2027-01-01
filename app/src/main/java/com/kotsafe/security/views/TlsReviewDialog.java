package com.kotsafe.security.views;

import android.app.Activity;
import android.widget.Toast;
import androidx.appcompat.app.AlertDialog;
import com.kotsafe.security.ai.TlsInvestigation;
import org.json.*;
import java.util.Date;

public final class TlsReviewDialog {
    private TlsReviewDialog() {}

    private static String metric(JSONObject data,String key) {
        return data.isNull(key) ? "Unknown" : data.optString(key);
    }

    public static void dashboard(Activity activity) {
        android.content.Context ctx = activity.getApplicationContext();
        new Thread(() -> {
            try {
                JSONObject posture = com.kotsafe.security.model.SocReview.snapshot(ctx);
                JSONObject flags = TlsInvestigation.run(ctx,"get_false_positive_statistics",new JSONObject());
                JSONObject providers = posture.getJSONObject("providers");
                StringBuilder text = new StringBuilder();
                text.append("Device posture  ·  ").append(metric(posture,"posture")).append("/100  ")
                        .append(metric(posture,"grade")).append("\nLast scan score  ·  ").append(metric(posture,"scan_score"))
                        .append("\nLast scan detections  ·  ").append(metric(posture,"scan_threats"));
                if (!posture.isNull("scan_time")) text.append("\n").append(new Date(posture.getLong("scan_time")));
                text.append("\nReassessed drift alerts  ·  ").append(metric(posture,"reviewed_drift"));
                JSONArray reasons = posture.optJSONArray("warnings");
                if (reasons != null) for (int i=0; i<reasons.length(); i++)
                    text.append("\n• ").append(reasons.optString(i));
                text.append("\n\nUnresolved alerts  ·  ").append(metric(posture,"unresolved"))
                        .append("\nHigh priority  ·  ").append(metric(posture,"high"))
                        .append("\nRecent distinct TLS findings  ·  ").append(metric(flags,"findings"))
                        .append("\nSuspected false positives  ·  ").append(metric(flags,"suspected_false_positives"))
                        .append("\nAccuracy requires labeled data.\n\nProvider status on this device");
                java.util.Iterator<String> names = providers.keys();
                while (names.hasNext()) {
                    String code = names.next();
                    text.append("\n").append(code).append("  ·  ").append(metric(providers,code));
                }
                activity.runOnUiThread(() -> {
                    if (activity.isFinishing() || activity.isDestroyed()) return;
                    new AlertDialog.Builder(activity).setTitle("Security overview").setMessage(text)
                            .setPositiveButton("Investigate TLS",(d,i) -> show(activity))
                            .setNeutralButton("Review legacy TLS",(d,i) -> new Thread(() -> {
                                try {
                                    int n = com.kotsafe.security.model.SocReview.reassess(ctx);
                                    activity.runOnUiThread(() -> {
                                        Toast.makeText(ctx,n + " reviewed. Ambiguous alerts and firewall rules unchanged.",Toast.LENGTH_LONG).show();
                                        if (!activity.isFinishing() && !activity.isDestroyed()) dashboard(activity);
                                    });
                                } catch (Exception failure) {
                                    activity.runOnUiThread(() -> Toast.makeText(ctx,"Review unavailable",Toast.LENGTH_SHORT).show());
                                }
                            },"KotSafe-Legacy").start())
                            .setNegativeButton(android.R.string.cancel,null).show();
                });
            } catch (Exception unavailable) {
                activity.runOnUiThread(() -> Toast.makeText(ctx,"Overview unavailable",Toast.LENGTH_LONG).show());
            }
        },"KotSafe-Overview").start();
    }

    public static void show(Activity activity) {
        load(activity, null, null);
    }

    private static void load(Activity a, String id, String review) {
        new Thread(() -> {
            try {
                if (review != null) TlsInvestigation.review(a.getApplicationContext(), id, review);
                JSONObject data = TlsInvestigation.run(a.getApplicationContext(),
                        id == null ? "get_incident_timeline" : "investigate_security_finding",
                        new JSONObject().put("incident_id", id));
                a.runOnUiThread(() -> {
                    if (a.isFinishing() || a.isDestroyed()) return;
                    AlertDialog.Builder dialog = new AlertDialog.Builder(a);
                    if (id == null) {
                        JSONArray findings = data.optJSONArray("recent_findings");
                        if (findings == null || findings.length() == 0) {
                            dialog.setTitle("TLS investigations").setMessage("No recent TLS findings recorded.")
                                    .setPositiveButton(android.R.string.ok, null).show();
                            return;
                        }
                        String[] labels = new String[findings.length()];
                        for (int i = 0; i < labels.length; i++) {
                            JSONObject f = findings.optJSONObject(i);
                            labels[i] = (f.optLong("mute_until_ms") > 0 ? "Muted · " : "") + f.optString("package", "Unknown app") + " · " + f.optString("severity") + " · " + f.optString("state")
                                    + "\n" + new Date(f.optLong("timestamp_ms"));
                        }
                        dialog.setTitle("TLS investigations").setItems(labels, (d, i) ->
                                load(a, findings.optJSONObject(i).optString("incident_id"), null))
                                .setNegativeButton(android.R.string.cancel, null).show();
                        return;
                    }
                    JSONArray history = data.optJSONArray("history");
                    StringBuilder notes = new StringBuilder();
                    if (data.has("review_reason")) notes.append("\n\nLegacy review v3 · HIGH → LOW\n")
                            .append(data.optString("review_reason"));
                    JSONObject correlation = data.optJSONObject("correlation");
                    if (correlation != null) {
                        notes.append("\n\nAdditional local review · shadow mode")
                                .append("\n").append(correlation.optString("verdict"))
                                .append(" · Risk ").append(correlation.optInt("risk"))
                                .append(" · Confidence ").append(correlation.optInt("confidence_score"))
                                .append("/100 (uncalibrated)");
                        for (String key : new String[]{"support","contrary","missing","benign"}) {
                            JSONArray entries = correlation.optJSONArray(key);
                            if (entries == null || entries.length()==0) continue;
                            notes.append("\n").append(key).append(" · ");
                            for (int j=0;j<entries.length();j++) notes.append(entries.optString(j)).append(". ");
                        }
                    }
                    for (int i = 0; i < history.length(); i++) {
                        JSONObject item = history.optJSONObject(i);
                        notes.append("\n").append(item.optString("review")).append(" · ")
                                .append(new Date(item.optLong("timestamp_ms")));
                    }
                    long expiry = data.optLong("mute_until_ms");
                    if (expiry > 0) notes.insert(0, "\nMuted until " + new Date(expiry));
                    String[] actions = java.util.Arrays.copyOf(TlsInvestigation.REVIEWS,
                            data.optBoolean("can_mute") ? 6 : 5);
                    if (expiry > 0 && actions.length == 6) actions[5] = TlsInvestigation.REVIEWS[6];
                    dialog.setTitle(data.optJSONObject("finding").optString("package", "Unknown app"))
                            .setMessage("Verdict · " + data.optString("verdict") + "\nRisk · "
                                    + data.optInt("risk") + "/100 · Low confidence\n" + data.optString("support")
                                    + "\n" + data.optString("ja4") + "\n\nMissing evidence\n" + data.optString("missing")
                                    + "\n\nPossible explanations\n" + data.optString("benign_explanation")
                                    + "\n\n" + data.optString("recommendation") + "\n\nIncident " + id + notes)
                            .setNeutralButton("Security passport", (d,which) -> {
                                JSONObject finding = data.optJSONObject("finding");
                                if (finding == null || finding.isNull("package") || finding.optString("package").isEmpty())
                                    Toast.makeText(a,"App identity unavailable",Toast.LENGTH_SHORT).show();
                                else AppPassport.show(a,finding.optString("package"));
                            })
                            .setPositiveButton("Review", (d, which) -> new AlertDialog.Builder(a)
                                    .setTitle("Record review · monitoring stays on")
                                    .setItems(actions, (x, i) ->
                                            load(a, id, actions[i])).show())
                            .setNegativeButton("Back", (d, which) -> show(a)).show();
                });
            } catch (Exception failure) {
                a.runOnUiThread(() -> Toast.makeText(a.getApplicationContext(),
                        "Investigation unavailable. Check timeline before retrying.", Toast.LENGTH_LONG).show());
            }
        }, "KotSafe-TLS-review").start();
    }
}
