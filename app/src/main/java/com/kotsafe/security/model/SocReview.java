package com.kotsafe.security.model;

import android.content.Context;
import com.kotsafe.security.model.UnifiedIncidentTimeline.IncidentEvent;
import java.util.*;
import org.json.*;

/** Bounded device-only analysis. Never initiates an external lookup or a response action. */
public final class SocReview {
    private SocReview() {}
    private static final String DRIFT = "JA4_TLS_STACK_DRIFT";

    static boolean legacyTitle(String title) {
        if (title == null) return false;
        String t = title.trim().toUpperCase(Locale.ROOT).replace(' ','_');
        return t.equals(DRIFT) || t.equals("TLS_STACK_DRIFT");
    }

    // Exact templates from the old Android detector and AutonomousSocAnalyst.
    // A title, feedback or the current installed package cannot prove old evidence.
    private static final String TARGET = "([A-Za-z0-9.:%_-]{1,253})";
    private static final String SHIFT = "Anomalous TLS/QUIC stack shift [(]([tq][a-z0-9]{2}[di][0-9]{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12})[)] contacting ";
    private static final java.util.regex.Pattern PENDING = java.util.regex.Pattern.compile(
            SHIFT + TARGET + " Target: \\2[.] Pending user confirmation[.]");
    private static final java.util.regex.Pattern AUTO = java.util.regex.Pattern.compile(
            "(?:Block rule loaded into the active firewall[.]|Block rule saved[.] Firewall activation or rule loading is pending[.]) Target: "
            + TARGET + "[.] " + SHIFT + "\\1");

    static boolean driftOnly(AlertRecord r) {
        if (r.type != AlertRecord.AlertType.MALWARE || r.severity != AlertRecord.Severity.HIGH
                || r.id == null || r.id.isEmpty() || r.message == null || r.message.length() > 1024
                || r.occurrenceCount != 1 || r.quarantineRecordId >= 0
                || r.quarantineSha256 != null || r.quarantinePath != null) return false;
        return ("⚠️ JA4 TLS STACK DRIFT".equals(r.title) && PENDING.matcher(r.message).matches())
            || ("Autopilot: JA4 TLS STACK DRIFT".equals(r.title) && AUTO.matcher(r.message).matches());
    }

    static String reviewKey(AlertRecord r) {
        return AppIntegrityEngine.digest("legacy-v3|" + r.id + "|" + r.timestampMs + "|" + r.title + "|" + r.message);
    }

    public static AlertRecord.Severity currentSeverity(Context ctx, AlertRecord r) {
        if (!driftOnly(r)) return r.severity;
        try {
            if (UnifiedIncidentTimeline.getInstance(ctx).hasDriftAssessment(reviewKey(r)))
                return AlertRecord.Severity.LOW;
        } catch (RuntimeException unavailable) {
            // Losing access to a review must never lower priority.
        }
        return r.severity;
    }

    public static synchronized int reassess(Context ctx) {
        UnifiedIncidentTimeline timeline = UnifiedIncidentTimeline.getInstance(ctx);
        int added = 0;
        for (AlertRecord old : AlertStore.getInstance(ctx).getAll()) {
            if (old.isResolved() || !driftOnly(old)) continue;
            String key = reviewKey(old);
            if (timeline.hasDriftAssessment(key)) continue;
            timeline.recordReview(new IncidentEvent.Builder().title(DRIFT)
                .type(UnifiedIncidentTimeline.EventType.HEURISTIC_ANOMALY)
                .detail("TLS v2 | unknown | unknown | unverified | Legacy v3 · HIGH to LOW · drift only · original time " + old.timestampMs)
                .severity(UnifiedIncidentTimeline.Severity.LOW).risk(10)
                .sourceApp("").correlationId(key).build());
            if (++added == 20) break;
        }
        return added;
    }

    public static JSONObject snapshot(Context context) throws Exception {
        DeviceSecurityEngine.DevicePosture device = DeviceSecurityEngine.evaluate(context);
        JSONObject out = new JSONObject().put("posture",device.overallScore)
                .put("reviewed_drift",device.reviewedDrift)
                .put("warnings",new JSONArray(device.riskWarnings))
                .put("grade",device.postureGrade).put("high",device.alertCoverage ? device.unresolvedHigh : JSONObject.NULL)
                .put("providers",new JSONObject(ThreatIntelRouter.getInstance(context).status()));
        ScanReportEntry last = ScanReportDbHelper.getInstance(context).getLatestValidAssessment();
        out.put("scan_score",last != null && last.hasCoverage() ? last.securityScore : JSONObject.NULL)
                .put("scan_threats",last != null && last.hasCoverage() ? last.threatsDetected : JSONObject.NULL)
                .put("scan_time",last == null ? JSONObject.NULL : last.timestamp);
        int open = 0;
        for (AlertRecord r : AlertStore.getInstance(context).getAll()) if (!r.isResolved()) open++;
        out.put("unresolved",device.alertCoverage ? open : JSONObject.NULL);
        return out;
    }

    public static JSONObject shadow(Context context,IncidentEvent event) throws Exception {
        String pkg = event.sourceApp;
        JSONObject app = AppIntegrityEngine.inspect(context,pkg);
        boolean matched = pkg != null && !pkg.isEmpty() && event.detail.contains(" | bound | ")
                && app.has("signers_sha256") && app.optLong("updated_ms",Long.MAX_VALUE) <= event.timestampMs
                && event.detail.contains("identity=" + AppIntegrityEngine.binding(app) + " ");
        long updated = matched ? app.optLong("updated_ms",0) : 0;
        EvidenceCorrelationEngine.Assessment a = EvidenceCorrelationEngine.evaluate(pkg,
                matched ? FileHashDbHelper.getInstance(context).queryHashesByPackage(pkg) : null,
                matched ? UrlVisitDbHelper.getInstance(context).getVisitsForPackage(pkg,50) : null,
                System.currentTimeMillis(),updated,true,false);
        if (!matched) a.missing.add("Historical signer continuity");
        return new JSONObject().put("policy","correlation-v2").put("mode","shadow")
                .put("identity_matched",matched).put("verdict",a.verdict).put("risk",a.score)
                .put("confidence_score",a.confidence).put("calibrated",false)
                .put("support",new JSONArray(a.support)).put("missing",new JSONArray(a.missing))
                .put("contrary",new JSONArray(a.contrary)).put("benign",new JSONArray(a.benign));
    }
}
