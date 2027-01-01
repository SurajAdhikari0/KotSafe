package com.kotsafe.security.ai;

import android.content.Context;
import com.kotsafe.security.model.AppIntegrityEngine;
import com.kotsafe.security.model.UnifiedIncidentTimeline;
import com.kotsafe.security.model.UnifiedIncidentTimeline.IncidentEvent;
import org.json.*;
import java.util.*;

/** Bounded projections. Never feed free-form incident text or provider content into instructions. */
public final class TlsInvestigation {
    private TlsInvestigation() {}
    private static final String REVIEW = "TLS_REVIEW_V2";
    private static final String FEEDBACK = "Suspected false positive";
    private static final String MUTE = "Mute this TLS alert for 24 hours";
    private static final String UNMUTE = "Revoke mute";
    public static final String[] REVIEWS = {FEEDBACK, "Confirmed legitimate", "Resolved", "Reopened", "Reanalyzed", MUTE, UNMUTE};

    public static boolean isMuted(Context ctx, String id) {
        return muteExpiry(UnifiedIncidentTimeline.getInstance(ctx).tlsHistory(200), id) > 0;
    }

    private static long muteExpiry(List<IncidentEvent> events, String id) {
        for (IncidentEvent e : events) {
            if (!valid(e) || !id.equals(e.correlationId) || !REVIEW.equals(e.title)) continue;
            if (UNMUTE.equals(e.detail)) return 0;
            if (MUTE.equals(e.detail)) {
                long age = System.currentTimeMillis() - e.timestampMs;
                return age >= 0 && age < 86400000L ? e.timestampMs + 86400000L : 0;
            }
        }
        return 0;
    }

    private static boolean valid(IncidentEvent e) {
        return e.correlationId != null && e.correlationId.matches("[a-f0-9]{64}") &&
                (REVIEW.equals(e.title) ? Arrays.asList(REVIEWS).contains(e.detail) :
                        e.detail != null && e.detail.startsWith("TLS v2 | "));
    }
    private static String fingerprint(IncidentEvent e) {
        String[] fields = e.detail.split(" ", 5);
        return fields.length >= 4 && fields[3].matches("[tq][a-z0-9]{9}_[0-9a-f]{12}_[0-9a-f]{12}")
                ? fields[3] : "unknown";
    }
    private static JSONObject summary(IncidentEvent e) throws Exception {
        return new JSONObject().put("incident_id", e.correlationId).put("timestamp_ms", e.timestampMs)
                .put("rule", e.title).put("severity", e.severity.name())
                .put("package", e.sourceApp != null && e.sourceApp.matches("[a-zA-Z0-9_.]{1,160}") ?
                        e.sourceApp : JSONObject.NULL);
    }
    public static void review(Context ctx, String incident, String label) throws Exception {
        if (!Arrays.asList(REVIEWS).contains(label)) throw new IllegalArgumentException();
        UnifiedIncidentTimeline db = UnifiedIncidentTimeline.getInstance(ctx);
        for (IncidentEvent e : db.tlsHistory(200)) {
            if (!valid(e) || REVIEW.equals(e.title) || !e.correlationId.equals(incident)) continue;
            if (MUTE.equals(label) && !e.detail.contains(" | bound | "))
                throw new IllegalStateException("Missing app or network identity");
            db.recordReview(new IncidentEvent.Builder().title(REVIEW).sourceApp(e.sourceApp)
                    .detail(label).severity(UnifiedIncidentTimeline.Severity.INFO)
                    .risk(0).correlationId(incident).build());
            return;
        }
        throw new IllegalStateException("Finding unavailable");
    }
    public static JSONObject run(Context ctx, String action, JSONObject args) throws Exception {
        JSONObject out = new JSONObject().put("policy", "tls-v2").put("source", "local_timeline");
        if (action.equals("get_detection_engine_status"))
            return out.put("fingerprints", "advisory_only").put("trusted_learning", false)
                    .put("correlation_mode", "shadow")
                    .put("paired_relay", com.kotsafe.security.model.backend.CustomHttpProvider.relayProtection())
                    .put("independent_validation", "unknown").put("capture_active",
                            com.kotsafe.security.CaptureService.isServiceActive());
        List<IncidentEvent> events = UnifiedIncidentTimeline.getInstance(ctx).tlsHistory(200);
        Map<String, IncidentEvent> recent = new LinkedHashMap<>();
        Set<String> flags = new HashSet<>();
        for (IncidentEvent e : events) if (valid(e)) {
            if (!REVIEW.equals(e.title)) recent.putIfAbsent(e.correlationId, e);
            else if (FEEDBACK.equals(e.detail)) flags.add(e.correlationId);
        }
        out.put("window_events", events.size()).put("window_limit", 200);
        if (action.equals("get_false_positive_statistics")) {
            flags.retainAll(recent.keySet());
            return out.put("findings", recent.size()).put("suspected_false_positives", flags.size())
                    .put("verified_false_positive_rate", JSONObject.NULL);
        }
        JSONArray list = new JSONArray();
        Map<String,String> disposition = new HashMap<>();
        for (IncidentEvent x : events) if (valid(x) && REVIEW.equals(x.title) &&
                Arrays.asList("Resolved","Reopened","Confirmed legitimate").contains(x.detail))
            disposition.putIfAbsent(x.correlationId,x.detail);
        if (action.equals("get_incident_timeline")) {
            for (IncidentEvent e : recent.values()) {
                if (list.length() >= 12) break;
                list.put(summary(e).put("mute_until_ms", muteExpiry(events, e.correlationId))
                        .put("state",disposition.getOrDefault(e.correlationId,"Open")));
            }
            return out.put("recent_findings", list);
        }
        String id = args.getString("incident_id");
        IncidentEvent e = recent.get(id);
        if (e == null) throw new IllegalArgumentException("Finding unavailable");
        out.put("finding", summary(e)).put("mute_until_ms", muteExpiry(events, id))
                .put("can_mute", e.detail.contains(" | bound | "));
        if (action.equals("submit_false_positive_feedback")) {
            review(ctx, id, FEEDBACK);
            return out.put("feedback", FEEDBACK).put("suppressed", muteExpiry(events, id) > 0);
        }
        if (action.equals("get_application_integrity")) {
            JSONObject integrity = AppIntegrityEngine.inspectInstalled(ctx, e.sourceApp);
            integrity.remove("uid");
            return out.put("current_install", integrity).put("identity_continuity", "unknown");
        }
        if (action.equals("get_tls_fingerprint_history")) {
            for (IncidentEvent x : events) {
                if (list.length() >= 10) break;
                if (!valid(x) || REVIEW.equals(x.title) || e.sourceApp == null || e.sourceApp.isEmpty()
                        || !e.sourceApp.equals(x.sourceApp)) continue;
                list.put(summary(x).put("ja4", fingerprint(x)));
            }
            return out.put("observations", list).put("identity_continuity", "unknown");
        }
        if (!Arrays.asList("investigate_security_finding","get_threat_confidence",
                "get_incident_evidence","reanalyze_security_finding").contains(action))
            throw new IllegalArgumentException();
        for (IncidentEvent x : events) {
            if (valid(x) && id.equals(x.correlationId) && REVIEW.equals(x.title) && list.length() < 8)
                list.put(new JSONObject().put("review", x.detail).put("timestamp_ms", x.timestampMs));
        }
        try {
            out.put("correlation", com.kotsafe.security.model.SocReview.shadow(ctx,e));
        } catch (Exception unavailable) { out.put("correlation", JSONObject.NULL); }
        if (e.detail.startsWith("TLS v2 | unknown | unknown | unverified | Legacy v3"))
            out.put("assessment_version","legacy-v3").put("original_severity","HIGH")
                    .put("review_reason","Only TLS drift in the original alert. No firewall rule was changed.");
        boolean hit = e.title.equals("MERCENARY_JA4_FINGERPRINT");
        return out.put("ja4", fingerprint(e)).put("verdict", hit ? "suspicious" : "unknown")
                .put("risk", hit ? 40 : 10).put("confidence", "low").put("confidence_probability", JSONObject.NULL)
                .put("support", hit ? "Fingerprint feed match" : "Unusual or changed TLS stack")
                .put("contradictory", "No contrary evidence recorded")
                .put("missing", "Independent IOC, verified signer reference, payload visibility")
                .put("benign_explanation", "App update, TLS library or network change")
                .put("recommendation", "Check app identity and destination reputation before taking action")
                .put("history", list).put("containment", false);
    }
}
