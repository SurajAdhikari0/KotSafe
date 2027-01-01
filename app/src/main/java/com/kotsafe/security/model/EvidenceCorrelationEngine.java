package com.kotsafe.security.model;

import java.util.*;

/** Local assessment. A category contributes at most once. Repetition never votes. */
public final class EvidenceCorrelationEngine {
    private EvidenceCorrelationEngine() {}
    public static final long DAY = 86400000L;
    public static final class Assessment {
        public final List<String> support = new ArrayList<>(), missing = new ArrayList<>(),
                contrary = new ArrayList<>(), benign = new ArrayList<>();
        public int score, confidence;
        public String verdict = "unknown";
    }

    public static Assessment evaluate(String pkg, List<FileHashEntry> hashes, List<UrlVisitLog> visits,
                                      long now, long updated, boolean tlsSignal, boolean exactCurrentHash) {
        Assessment a = new Assessment();
        boolean staticRisk = false, staticReview = false, networkRisk = false, networkReview = false;
        boolean checkedFiles = false, checkedNetwork = false;
        BehavioralAnalysisEngine behavior = new BehavioralAnalysisEngine();
        boolean blockedFlag = false;
        boolean identified = pkg != null && !pkg.isEmpty() && updated > 0 && updated <= now;
        if (!identified) a.missing.add("Current installation identity or update time");
        if (identified && hashes != null) for (FileHashEntry h : hashes) {
            if (!pkg.equals(h.packageName) || h.scanTimestamp < Math.max(updated,now-7*DAY)
                    || h.scanTimestamp > now || !FileHashEntry.SCAN_STATUS_DONE.equals(h.scanStatus)
                    || h.sha256 == null || !h.sha256.matches("(?i)[0-9a-f]{64}")) continue;
            if (FileHashEntry.THREAT_MALICIOUS.equals(h.threatStatus)) staticRisk = true;
            else if (FileHashEntry.THREAT_SUSPICIOUS.equals(h.threatStatus)) staticReview = true;
            else if (!FileHashEntry.THREAT_CLEAN.equals(h.threatStatus)) continue;
            checkedFiles = true;
        }
        if (identified && visits != null) for (UrlVisitLog v : visits) {
            if (v == null || !pkg.equals(v.packageName) || v.timestamp < Math.max(updated,now-DAY) || v.timestamp > now) continue;
            String host = ThreatIntelAggregator.host(v.domain == null || v.domain.isEmpty() ? v.ip : v.domain);
            if (host == null) continue;
            boolean bad = "MALICIOUS".equals(v.verdict);
            boolean review = "SUSPICIOUS".equals(v.verdict) || "HIGH".equals(v.verdict);
            if (bad || review || "SAFE".equals(v.verdict)) checkedNetwork = true;
            if (bad || review) {
                behavior.add(host,v.timestamp,v.wasBlocked);
                blockedFlag |= v.wasBlocked;
            }
            if (!v.wasBlocked && (bad || review)) {
                networkRisk |= bad;
                networkReview |= review;
            }
        }
        if (tlsSignal) a.support.add("TLS anomaly only carries advisory weight");
        if (staticRisk || staticReview) a.support.add(staticRisk ? "Recent flagged file hash" : "Suspicious file indicator");
        if (networkRisk || networkReview) a.support.add(networkRisk ? "Recent contact with flagged infrastructure" : "Suspicious destination");
        if (checkedFiles && !staticRisk && !staticReview) a.contrary.add("No flagged hash in recent completed records");
        if (checkedNetwork && !networkRisk && !networkReview) a.contrary.add("No flagged unblocked contact in recent verdicts");
        if (!checkedFiles) a.missing.add("Recent file scan for this installation");
        if (!checkedNetwork) a.missing.add("Recent attributed network verdicts");
        behavior.explain(a);
        if (tlsSignal) a.benign.add("TLS library, network or application update");
        if (networkRisk || networkReview) a.benign.add("Shared hosting or embedded third-party content");
        a.score = Math.min(65,(staticRisk ? 50 : staticReview ? 20 : 0)
                + (networkRisk ? 40 : networkReview ? 15 : 0) + (tlsSignal ? 10 : 0));
        if (identified && exactCurrentHash) {
            a.support.add("Installed base APK matches a fresh exact malware sample hash");
            a.verdict = "confirmed malicious"; a.score = 95; a.confidence = 95;
        } else if (staticRisk && networkRisk) {
            a.verdict = "suspicious"; a.confidence = 55;
            a.missing.add("Independent provenance of file and network verdicts");
        } else if (staticRisk || networkRisk || staticReview || networkReview) {
            a.verdict = "suspicious"; a.confidence = 35;
        } else if (checkedFiles && checkedNetwork && !blockedFlag && !tlsSignal) {
            a.verdict = "likely benign"; a.confidence = 40;
        } else if (tlsSignal) a.confidence = 10;
        return a;
    }

    static boolean periodic(SortedSet<Long> samples) {
        if (samples.size() < 6) return false;
        long mean = (samples.last()-samples.first())/(samples.size()-1);
        if (mean < 30000 || mean > 3600000) return false;
        Long last = null;
        for (long t : samples) {
            if (last != null && Math.abs(t-last-mean) > mean/10) return false;
            last = t;
        }
        return true;
    }
}
