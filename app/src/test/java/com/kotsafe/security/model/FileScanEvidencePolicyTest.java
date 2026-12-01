package com.kotsafe.security.model;
import java.util.Arrays;
import java.util.Collections;
import org.junit.Test;
import static org.junit.Assert.*;
public class FileScanEvidencePolicyTest {
    private YaraRuleEngine.YaraMatch match(String severity) {
        YaraRuleEngine.YaraMatch m = new YaraRuleEngine.YaraMatch();
        m.severity = severity; m.ruleName = severity; m.description = "test evidence"; return m;
    }
    @Test public void bloomDoesNotMaskLaterMaliciousMatch() {
        FileHashEntry e = new FileHashEntry(); e.threatStatus = FileHashEntry.THREAT_CLEAN;
        FileScanEvidencePolicy.apply(e, true, Arrays.asList(match("SUSPICIOUS"), match("MALICIOUS")));
        assertEquals(FileHashEntry.THREAT_MALICIOUS, e.threatStatus);
        assertTrue(e.threatDetails.contains("MALICIOUS"));
    }
    @Test public void bloomAloneIsOnlySuspicious() {
        FileHashEntry e = new FileHashEntry(); e.threatStatus = FileHashEntry.THREAT_CLEAN;
        FileScanEvidencePolicy.apply(e, true, Collections.emptyList());
        assertEquals(FileHashEntry.THREAT_SUSPICIOUS, e.threatStatus);
    }
    @Test public void filenameWarningCannotReplaceConfirmedEvidence() {
        FileHashEntry e = new FileHashEntry(); e.threatStatus = FileHashEntry.THREAT_CLEAN;
        FileScanEvidencePolicy.warn(e, "double extension");
        assertEquals(FileHashEntry.THREAT_SUSPICIOUS, e.threatStatus);
        e.threatStatus = FileHashEntry.THREAT_MALICIOUS; e.threatDetails = "confirmed";
        FileScanEvidencePolicy.warn(e, "archive limit");
        assertEquals(FileHashEntry.THREAT_MALICIOUS, e.threatStatus);
        assertEquals("confirmed", e.threatDetails);
    }
    @Test public void confirmedEvidenceIsPreserved() {
        FileHashEntry e = new FileHashEntry(); e.threatStatus = FileHashEntry.THREAT_MALICIOUS; e.threatDetails = "confirmed";
        FileScanEvidencePolicy.apply(e, true, Collections.singletonList(match("SUSPICIOUS")));
        assertEquals(FileHashEntry.THREAT_MALICIOUS, e.threatStatus); assertEquals("confirmed", e.threatDetails);
    }
}
