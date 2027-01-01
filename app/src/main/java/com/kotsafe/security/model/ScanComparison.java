package com.kotsafe.security.model;

import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Compare observations only. Disappearance from a scan is not remediation. */
public final class ScanComparison {
    private ScanComparison() {}

    static String capture(List<AntivirusEvidenceItem> items) {
        if (items == null) return null;
        Map<String,String> flags = new TreeMap<>();
        for (AntivirusEvidenceItem item : items) {
            if (item == null || item.isQuarantined) continue;
            boolean malicious = AntivirusEvidenceItem.SEVERITY_MALICIOUS.equals(item.severity);
            if (!malicious && !AntivirusEvidenceItem.SEVERITY_SUSPICIOUS.equals(item.severity)) continue;
            String key = AppIntegrityEngine.digest(AntivirusScanEngine.findingKey(item));
            if (malicious || !flags.containsKey(key)) flags.put(key, malicious ? "M" : "S");
            if (flags.size() > 512) return null; // Do not compare truncated sets.
        }
        StringBuilder data = new StringBuilder();
        for (Map.Entry<String,String> flag : flags.entrySet())
            data.append(flag.getKey()).append(flag.getValue());
        return data.toString();
    }

    private static Map<String,String> flags(ScanReportEntry r) {
        String data = r.findingSnapshot;
        if (data == null || !r.hasCoverage() || data.length() > 512*65 || data.length()%65 != 0) return null;
        Map<String,String> result = new TreeMap<>();
        int malicious = 0;
        for (int i=0; i<data.length(); i+=65) {
            String token = data.substring(i,i+65);
            if (!token.matches("[0-9a-f]{64}[MS]")) return null;
            if (token.endsWith("M")) malicious++;
            result.put(token.substring(0,64),token.substring(64));
        }
        return malicious == r.threatsDetected && result.size()-malicious == r.suspiciousDetected
                && result.size() == data.length()/65 ? result : null;
    }

    public static String summary(ScanReportEntry r) {
        String mode = r.scanMode != null && r.scanMode.matches("[A-Z_]{1,24}") ? r.scanMode : "Unknown";
        return "KotSafe scan #" + r.id + " · " + new Date(r.timestamp)
                + "\n" + mode + (r.isBackground ? " · Background" : " · Manual")
                + "\nScore " + AssessmentPolicy.scoreText(r)
                + " · " + r.threatsDetected + " threats · " + r.suspiciousDetected + " suspicious"
                + "\nApps " + r.packagesScanned + " · Splits " + r.splitsScanned + " · Files " + r.storageScanned
                + "\nIPs " + r.ipsScanned + " · URLs " + r.urlsScanned + " · " + r.durationMs/1000 + " s"
                + (r.coverageNotes == null ? "\nVisible app coverage unknown" : "\n" + r.coverageNotes)
                + (r.modelVersion > 0 ? "\nModel " + r.modelVersion + " · Signatures " + r.signatureVersion
                    : "\nHistorical summary only");
    }

    public static String compare(ScanReportEntry before, ScanReportEntry after) {
        String text = summary(before) + "\n\n" + summary(after)
                + PackageSnapshot.changes(before.packageSnapshot,after.packageSnapshot);
        Map<String,String> old = flags(before), now = flags(after);
        if (old == null || now == null) return text + "\n\nFinding comparison unavailable. Coverage or evidence incomplete.";
        int shared = 0, changed = 0;
        for (String key : now.keySet()) if (old.containsKey(key)) {
            shared++;
            if (!old.get(key).equals(now.get(key))) changed++;
        }
        return text + "\n\nNewly observed " + (now.size()-shared) + " · Persistent " + shared
                + "\nSeverity changed " + changed + " · No longer observed " + (old.size()-shared)
                + "\nScan coverage may differ. Missing findings do not prove resolution.";
    }
}
