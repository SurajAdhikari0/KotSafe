package com.kotsafe.security.ai;

import android.content.Context;
import androidx.preference.PreferenceManager;

import com.kotsafe.security.AppsResolver;
import com.kotsafe.security.CaptureService;
import com.kotsafe.security.ConnectionsRegister;
import com.kotsafe.security.Utils;
import com.kotsafe.security.model.AlertRecord;
import com.kotsafe.security.model.AlertStore;
import com.kotsafe.security.model.AppDescriptor;
import com.kotsafe.security.model.ConnectionDescriptor;
import com.kotsafe.security.model.DeviceSecurityEngine;
import com.kotsafe.security.model.FirewallLogDbHelper;
import com.kotsafe.security.model.FirewallLogEntry;
import com.kotsafe.security.model.MitreTechnique;
import com.kotsafe.security.model.Prefs;
import com.kotsafe.security.model.ScanReportDbHelper;
import com.kotsafe.security.model.ScanReportEntry;
import com.kotsafe.security.model.SecurityBlocklistManager;
import com.kotsafe.security.model.SecurityRulesDb;
import com.kotsafe.security.model.ThreatIntelManager;
import com.kotsafe.security.model.ThreatIntelProvider;
import com.kotsafe.security.model.ThreatIntelRouter;
import com.kotsafe.security.model.TravelSecurityProfile;
import com.kotsafe.security.model.backend.CustomHttpProvider;
import com.kotsafe.security.security.response.ResponseEngine;

import org.json.JSONArray;
import org.json.JSONObject;

import java.net.InetAddress;
import java.util.List;
import java.util.Locale;

/** Bounded, credential-free SOC telemetry, threat-intel lookup, and containment adapter for ChatGPT. */
final class ChatGptSocBridge {
    private static final int MAX_STR = 240;

    private ChatGptSocBridge() {}

    static JSONObject getSocPosture(Context context) throws Exception {
        DeviceSecurityEngine.DevicePosture posture = DeviceSecurityEngine.evaluate(context);
        JSONObject out = new JSONObject()
                .put("observed_at", System.currentTimeMillis() / 1000L)
                .put("source", "kotsafe_android")
                .put("overall_score", posture.overallScore)
                .put("posture_grade", safe(posture.postureGrade, 32))
                .put("security_patch_date", safe(posture.securityPatchDate, 32))
                .put("patch_age_months", posture.patchAgeMonths)
                .put("is_patch_current", posture.isPatchCurrent)
                .put("is_encrypted", posture.isEncrypted)
                .put("is_lock_screen_secured", posture.isLockScreenSecured)
                .put("is_adb_enabled", posture.isAdbEnabled)
                .put("is_developer_options_enabled", posture.isDeveloperOptionsEnabled)
                .put("is_vpn_active", posture.isVpnActive)
                .put("is_vpn_lockdown_enabled", posture.isVpnLockdownEnabled)
                .put("travel_high_risk_mode", TravelSecurityProfile.isEnabled(context))
                .put("direct_ip_blocking", Prefs.blockDirectIp(PreferenceManager.getDefaultSharedPreferences(context)))
                .put("kill_switch_enabled", CustomHttpProvider.isKillSwitchEnabled(context))
                .put("stalkerware_threat_count", posture.stalkerwareThreatCount)
                .put("high_risk_apps", boundStrings(posture.highRiskApps, 15, 120))
                .put("risk_warnings", boundStrings(posture.riskWarnings, 12, 180))
                .put("actionable_recommendations", boundStrings(posture.actionableRecommendations, 12, 180))
                .put("positive_factors", boundStrings(posture.positiveFactors, 8, 120));

        try {
            AlertStore alerts = AlertStore.getInstance(context);
            out.put("alert_total_count", alerts.getTotalCount())
                    .put("alert_high_severity_count", alerts.getHighSeverityCount())
                    .put("alert_raw_events_count", alerts.getRawEventsCount());
        } catch (Exception ignored) {}

        try {
            List<MitreTechnique> techniques = MitreTechnique.getTechniquesWithMappedAlerts(context);
            int active = 0;
            int suspicious = 0;
            int defended = 0;
            JSONArray mapped = new JSONArray();
            if (techniques != null) {
                for (MitreTechnique tech : techniques) {
                    if (tech.statusLevel == MitreTechnique.STATUS_ACTIVE_THREAT) active++;
                    else if (tech.statusLevel == MitreTechnique.STATUS_SUSPICIOUS) suspicious++;
                    else if (tech.statusLevel == MitreTechnique.STATUS_DEFENDED) defended++;
                    if ((tech.statusLevel == MitreTechnique.STATUS_ACTIVE_THREAT
                            || tech.statusLevel == MitreTechnique.STATUS_SUSPICIOUS) && mapped.length() < 8) {
                        mapped.put(new JSONObject()
                                .put("id", safe(tech.id, 32))
                                .put("name", safe(tech.name, 96))
                                .put("tactic", safe(tech.tactic == null ? "" : tech.tactic.label, 64))
                                .put("status", tech.statusLevel == MitreTechnique.STATUS_ACTIVE_THREAT ? "ACTIVE_THREAT" : "SUSPICIOUS"));
                    }
                }
            }
            out.put("mitre_active_threats", active)
                    .put("mitre_suspicious", suspicious)
                    .put("mitre_defended", defended)
                    .put("mitre_flagged_techniques", mapped);
        } catch (Exception ignored) {}
        return out;
    }

    static JSONObject getSecurityReport(Context context) throws Exception {
        ScanReportDbHelper db = ScanReportDbHelper.getInstance(context);
        ScanReportEntry report = db.getLatestReport();
        JSONObject out = new JSONObject()
                .put("observed_at", System.currentTimeMillis() / 1000L)
                .put("source", "kotsafe_android");
        if (report == null) {
            out.put("report_available", false);
        } else {
            out.put("report_available", true)
                    .put("report_timestamp_ms", report.timestamp)
                    .put("scan_mode", safe(report.scanMode, 24))
                    .put("is_background", report.isBackground)
                    .put("security_score", report.securityScore)
                    .put("threats_detected", report.threatsDetected)
                    .put("suspicious_detected", report.suspiciousDetected)
                    .put("low_risk_count", report.lowRiskCount)
                    .put("packages_scanned", report.packagesScanned)
                    .put("ips_scanned", report.ipsScanned)
                    .put("urls_scanned", report.urlsScanned)
                    .put("duration_ms", report.durationMs)
                    .put("summary", safe(report.summary, MAX_STR));
        }

        JSONArray recent = new JSONArray();
        try {
            for (ScanReportEntry entry : db.getAllReports(5)) {
                recent.put(new JSONObject()
                        .put("timestamp_ms", entry.timestamp)
                        .put("scan_mode", safe(entry.scanMode, 24))
                        .put("score", entry.securityScore)
                        .put("threats", entry.threatsDetected)
                        .put("suspicious", entry.suspiciousDetected)
                        .put("summary", safe(entry.summary, 160)));
            }
        } catch (Exception ignored) {}
        out.put("recent_reports", recent);

        JSONArray findings = new JSONArray();
        try {
            for (AlertRecord alert : AlertStore.getInstance(context).getAll()) {
                if (findings.length() >= 10) break;
                if (alert.type == AlertRecord.AlertType.MALWARE
                        || alert.type == AlertRecord.AlertType.QUARANTINE
                        || alert.type == AlertRecord.AlertType.ATTACK_PATTERN
                        || alert.type == AlertRecord.AlertType.SMARTSCREEN
                        || alert.type == AlertRecord.AlertType.DNS_ANOMALY
                        || alert.type == AlertRecord.AlertType.TLS_ERROR) {
                    findings.put(projectAlert(alert));
                }
            }
        } catch (Exception ignored) {}
        out.put("security_findings", findings);
        return out;
    }

    static JSONObject getNetworkIncidents(Context context) throws Exception {
        JSONObject out = new JSONObject()
                .put("observed_at", System.currentTimeMillis() / 1000L)
                .put("source", "kotsafe_android");

        JSONArray alertsArray = new JSONArray();
        try {
            for (AlertRecord alert : AlertStore.getInstance(context).getAll()) {
                if (alertsArray.length() >= 12) break;
                alertsArray.put(projectAlert(alert));
            }
        } catch (Exception ignored) {}
        out.put("recent_alerts", alertsArray);

        JSONArray threatFlows = new JSONArray();
        JSONArray blockedFlows = new JSONArray();
        try {
            FirewallLogDbHelper logDb = FirewallLogDbHelper.getInstance(context);
            out.put("total_logged_flows", logDb.getCount())
                    .put("total_blocked_flows", logDb.getBlockedCount());
            for (FirewallLogEntry entry : logDb.queryLogs("THREATS", null, 12, 0)) {
                threatFlows.put(projectLog(entry));
            }
            for (FirewallLogEntry entry : logDb.queryLogs("BLOCKED", null, 12, 0)) {
                blockedFlows.put(projectLog(entry));
            }
        } catch (Exception ignored) {}
        out.put("threat_flows", threatFlows)
                .put("recent_blocked_flows", blockedFlows);

        JSONArray activeConns = new JSONArray();
        try {
            ConnectionsRegister reg = CaptureService.getConnsRegister();
            if (reg != null) {
                AppsResolver resolver = new AppsResolver(context);
                int total = reg.getConnCount();
                out.put("active_socket_count", total);
                for (int i = 0; i < total && activeConns.length() < 10; i++) {
                    ConnectionDescriptor c = reg.getConn(i);
                    if (c == null) continue;
                    String appName = "UID " + c.uid;
                    AppDescriptor desc = resolver.getAppByUid(c.uid, 0);
                    if (desc != null && desc.getName() != null) appName = desc.getName();
                    activeConns.put(new JSONObject()
                            .put("app", safe(appName, 64))
                            .put("destination", safe((c.info != null && !c.info.isEmpty()) ? c.info : c.dst_ip, 120))
                            .put("dst_port", c.dst_port)
                            .put("l7proto", safe(c.l7proto, 24))
                            .put("bytes_sent", c.sent_bytes)
                            .put("bytes_rcvd", c.rcvd_bytes)
                            .put("blocked", c.is_blocked)
                            .put("block_reason", safe(c.block_reason, 96)));
                }
            }
        } catch (Exception ignored) {}
        out.put("active_connections_sample", activeConns);

        try {
            SecurityRulesDb rulesDb = SecurityRulesDb.getInstance(context);
            out.put("active_block_rules_count", rulesDb.getRuleCount())
                    .put("rule_total_hits", rulesDb.getTotalHits());
        } catch (Exception ignored) {}
        return out;
    }

    static JSONObject lookupThreatIndicator(Context context, String rawIndicator) throws Exception {
        String clean = rawIndicator == null ? "" : rawIndicator.trim();
        if (clean.isEmpty() || clean.length() > 253 || clean.matches(".*\\s.*")) {
            throw new IllegalArgumentException("Invalid indicator");
        }
        String iocType = classifyIndicator(clean);
        JSONObject out = new JSONObject()
                .put("observed_at", System.currentTimeMillis() / 1000L)
                .put("source", "kotsafe_android")
                .put("indicator", safe(clean, 253))
                .put("indicator_type", iocType);

        JSONArray localMatches = new JSONArray();
        try {
            for (SecurityRulesDb.SecurityRule rule : SecurityRulesDb.getInstance(context).searchRules(clean)) {
                if (localMatches.length() >= 5) break;
                localMatches.put(new JSONObject()
                        .put("type", safe(rule.type, 24))
                        .put("value", safe(rule.value, 160))
                        .put("action", safe(rule.action, 24))
                        .put("reason", safe(rule.reason, 120))
                        .put("source", safe(rule.source, 48)));
            }
        } catch (Exception ignored) {}
        out.put("local_rule_matches", localMatches);

        if ("IP".equals(iocType) && ThreatIntelManager.isPrivateOrLocalIp(clean)) {
            return out.put("is_local_or_private", true)
                    .put("verdict", "LOCAL_OR_PRIVATE")
                    .put("details", "Private or loopback IP address; external threat intelligence feeds not queried.");
        }

        ThreatIntelRouter router = ThreatIntelRouter.getInstance(context);
        out.put("provider_available", router.hasAnyProvider());
        ThreatIntelProvider.ThreatReport report;
        if ("HASH".equals(iocType)) report = router.queryHash(clean.toLowerCase(Locale.ROOT));
        else if ("IP".equals(iocType)) report = router.queryIp(clean);
        else report = router.queryDomain(clean);

        if (report == null) {
            return out.put("verdict", "NO_MATCH_OR_UNAVAILABLE")
                    .put("is_malicious", false)
                    .put("is_suspicious", false)
                    .put("risk_score", 0);
        }
        return out.put("verdict", safe(report.verdict, 32))
                .put("is_malicious", report.isMalicious)
                .put("is_suspicious", report.isSuspicious)
                .put("risk_score", report.riskScore)
                .put("confidence", report.confidence)
                .put("provider", safe(report.provider, 64))
                .put("malware_family", safe(report.malwareFamily, 80))
                .put("signature", safe(report.signature, 80))
                .put("details", safe(report.details, 400));
    }

    static JSONObject containThreat(Context context, String rawTarget, String targetType, String reason) throws Exception {
        String target = rawTarget == null ? "" : rawTarget.trim();
        String cleanReason = reason == null || reason.trim().isEmpty()
                ? "ChatGPT SOC analyst containment" : safe(reason.trim(), 180);
        if (target.isEmpty() || target.length() > 253 || target.matches(".*\\s.*")) {
            throw new IllegalArgumentException("Invalid containment target");
        }
        JSONObject out = new JSONObject()
                .put("observed_at", System.currentTimeMillis() / 1000L)
                .put("source", "kotsafe_android")
                .put("target", safe(target, 253))
                .put("target_type", safe(targetType, 16));

        if ("app".equals(targetType)) {
            if (target.equalsIgnoreCase(context.getPackageName()) || target.toLowerCase(Locale.ROOT).contains("kotsafe")) {
                return out.put("contained", false).put("note", "Self-protection refused isolation of KotSafe.");
            }
            if (Utils.isVerifiedGoogleTrustedService(context, target) || Utils.isEssentialOrBrowserApp(context, target)) {
                return out.put("contained", false)
                        .put("note", "Protected Google/essential/browser package cannot be isolated remotely; block specific malicious domains/IPs instead.");
            }
            ResponseEngine.getInstance(context).isolateApp(target, cleanReason);
            return out.put("contained", true)
                    .put("firewall_active", CaptureService.isFirewallRunning())
                    .put("note", "Recorded app isolation rule in KotSafe.");
        }

        SecurityBlocklistManager secMgr = SecurityBlocklistManager.getInstance(context);
        if (secMgr.isSystemWhitelisted(target) || SecurityBlocklistManager.isOfficialDomain(target)
                || SecurityBlocklistManager.isLocalOrConnectedDeviceIp(target)) {
            return out.put("contained", false)
                    .put("note", "Target is system-whitelisted, official KotSafe infrastructure, or a local/connected device IP.");
        }
        ResponseEngine.getInstance(context).blockDestination(target, cleanReason);
        return out.put("contained", true)
                .put("firewall_active", CaptureService.isFirewallRunning())
                .put("note", "Recorded destination block rule in KotSafe.");
    }

    static String classifyIndicator(String clean) {
        if (clean.matches("^[A-Fa-f0-9]{64}$")) return "HASH";
        if (clean.matches("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$") || clean.contains(":")) {
            try {
                InetAddress.getByName(clean);
                return "IP";
            } catch (Exception ignored) {}
        }
        return "DOMAIN";
    }

    private static JSONObject projectAlert(AlertRecord a) throws Exception {
        return new JSONObject()
                .put("id", safe(a.id, 64))
                .put("severity", a.severity != null ? a.severity.name() : "INFO")
                .put("type", a.type != null ? a.type.name() : "GENERAL")
                .put("title", safe(a.title, 120))
                .put("message", safe(a.message, MAX_STR))
                .put("source_app", safe(a.sourceApp, 96))
                .put("occurrence_count", a.occurrenceCount)
                .put("last_seen_ms", a.lastSeenMs)
                .put("mitre_technique_id", safe(a.mitreTechniqueId, 32))
                .put("is_resolved", a.isResolved());
    }

    private static JSONObject projectLog(FirewallLogEntry e) throws Exception {
        return new JSONObject()
                .put("timestamp_ms", e.timestamp)
                .put("app", safe(e.appName != null && !e.appName.isEmpty() ? e.appName : e.packageName, 64))
                .put("package_name", safe(e.packageName, 96))
                .put("dst_ip", safe(e.dstIp, 64))
                .put("dst_port", e.dstPort)
                .put("protocol", safe(e.protocol, 16))
                .put("l7proto", safe(e.l7proto, 24))
                .put("domain_or_url", safe(e.domainOrUrl, 160))
                .put("action", safe(e.action, 24))
                .put("block_reason", safe(e.blockReason, 96))
                .put("block_type", safe(e.blockType, 32))
                .put("threat_verdict", safe(e.threatVerdict, 24))
                .put("threat_score", e.threatScore)
                .put("threat_source", safe(e.threatSource, 48))
                .put("is_background", e.isBackground);
    }

    private static JSONArray boundStrings(List<String> items, int maxItems, int maxChars) {
        JSONArray arr = new JSONArray();
        if (items == null) return arr;
        for (String item : items) {
            if (arr.length() >= maxItems) break;
            if (item != null && !item.trim().isEmpty()) arr.put(safe(item, maxChars));
        }
        return arr;
    }

    private static String safe(String value, int maxLen) {
        if (value == null) return "";
        String cleaned = value.trim();
        return cleaned.length() <= maxLen ? cleaned : cleaned.substring(0, maxLen) + "…";
    }
}
