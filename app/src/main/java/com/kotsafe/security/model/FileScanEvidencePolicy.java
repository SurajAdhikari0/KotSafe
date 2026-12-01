package com.kotsafe.security.model;

import java.util.List;

/** Keeps probabilistic candidates below stronger file evidence. */
public final class FileScanEvidencePolicy {
    public static void warn(FileHashEntry entry, String reason) {
        if (!FileHashEntry.THREAT_CLEAN.equals(entry.threatStatus)) return;
        entry.threatStatus = FileHashEntry.THREAT_SUSPICIOUS;
        entry.threatDetails = reason;
    }

    public static void apply(FileHashEntry entry, boolean bloomHit, List<YaraRuleEngine.YaraMatch> matches) {
        if (FileHashEntry.THREAT_MALICIOUS.equals(entry.threatStatus)) return;
        YaraRuleEngine.YaraMatch selected = null;
        for (YaraRuleEngine.YaraMatch match : matches) {
            if (selected == null) selected = match;
            if (AntivirusEvidenceItem.SEVERITY_MALICIOUS.equals(match.severity)) {
                selected = match;
                break;
            }
        }
        if (selected != null) {
            entry.threatStatus = AntivirusEvidenceItem.SEVERITY_MALICIOUS.equals(selected.severity)
                    ? FileHashEntry.THREAT_MALICIOUS : FileHashEntry.THREAT_SUSPICIOUS;
            entry.threatDetails = "[" + selected.ruleName + "] " + selected.description;
        } else if (bloomHit && !FileHashEntry.THREAT_SUSPICIOUS.equals(entry.threatStatus)) {
            entry.threatStatus = FileHashEntry.THREAT_SUSPICIOUS;
            entry.threatDetails = "[Threat Intelligence] Probabilistic hash match — verification needed";
        }
    }
}
