package com.kotsafe.security.model;

import java.util.*;
import com.kotsafe.security.model.ThreatIntelProvider.ThreatReport;

/** Provider observations describe the indicator, not proof of an infected app. */
public final class ThreatIntelAggregator {
    private ThreatIntelAggregator() {}
    public static final long TTL = 6L * 3600000;
    static String family(String code) {
        switch (code) {
            case "MB": case "URLHAUS": case "THREATFOX": return "abuse.ch";
            // Upstream overlap with local and commercial feeds is not known.
            default: return "unverified";
        }
    }
    public static String host(String raw) {
        String host = ThreatIntelRouter.reputationHost(raw);
        if (host == null) return null;
        if (host.endsWith(".")) host = host.substring(0,host.length()-1);
        if (host.contains(":")) return host;
        if (host.length()>253 || !host.contains(".") || host.endsWith(".local") ||
                host.endsWith(".localhost") || host.endsWith(".internal") ||
                host.endsWith(".lan") || host.endsWith(".home.arpa")) return null;
        return host;
    }
    public static boolean publicAddress(String value) {
        if (value == null || !android.util.Patterns.IP_ADDRESS.matcher(value).matches()) return false;
        try {
            java.net.InetAddress a = java.net.InetAddress.getByName(value);
            byte[] b = a.getAddress();
            if (a.isAnyLocalAddress() || a.isLinkLocalAddress() || a.isLoopbackAddress()
                    || a.isSiteLocalAddress() || a.isMulticastAddress()) return false;
            if (b.length == 16) return (b[0] & 0xe0) == 0x20;
            return b[0]!=0 && (b[0]&255)<224 && !(b[0]==100 && (b[1]&192)==64);
        } catch (Exception bad) { return false; }
    }
    static ThreatReport combine(String indicator,String type,Map<String,ThreatReport> inputs) {
        ThreatReport out = ThreatReport.error("NONE",indicator);
        out.iocType = type;
        Set<String> sources = new TreeSet<>(), groups = new TreeSet<>();
        boolean clean = false, flagged = false, exact = false;
        for (Map.Entry<String,ThreatReport> entry : inputs.entrySet()) {
            ThreatReport r = entry.getValue();
            if (r == null || !r.hasVerdict() || !indicator.equalsIgnoreCase(r.iocValue)) continue;
            String code = entry.getKey();
            sources.add(code);
            clean |= r.isVerifiedClean();
            if (!(r.isMalicious || r.isSuspicious)) continue;
            groups.add(family(code));
            flagged = true;
            exact |= "HASH".equals(type) && "MB".equals(code) && r.exactSampleMatch && r.isMalicious;
            if (r.riskScore >= out.riskScore) {
                out.riskScore = Math.min(100, r.riskScore);
                out.malwareFamily = r.malwareFamily;
                out.details = r.details == null ? "" : r.details.substring(0,Math.min(384,r.details.length()));
            }
        }
        if (sources.isEmpty()) return out;
        out.provider = String.join(", ",sources);
        out.isMalicious = exact;
        out.exactSampleMatch = exact;
        out.isSuspicious = flagged && !exact;
        out.verdict = exact ? "MALICIOUS" : flagged ? "SUSPICIOUS" : clean ? "SAFE" : "UNKNOWN";
        out.riskScore = exact ? 95 : flagged ? Math.min(65,Math.max(30,out.riskScore)) : 0;
        out.confidence = exact ? .95f : flagged ? .40f : 0f;
        out.details = (out.details == null ? "" : out.details) + " | Sources " + out.provider
                + " | Upstream groups " + groups + (clean && flagged ? " | Conflicting reports" : "");
        return out;
    }
}
