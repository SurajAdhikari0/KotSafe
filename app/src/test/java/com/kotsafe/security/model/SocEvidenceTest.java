package com.kotsafe.security.model;

import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;

public class SocEvidenceTest {
    private static final long NOW = 1000000000L;
    private static final String PKG = "app.test.valid";
    private static final String HASH = "abcdef0123456789".repeat(4);
    private static FileHashEntry file() {
        FileHashEntry f = new FileHashEntry();
        f.packageName=PKG; f.sha256=HASH; f.scanTimestamp=NOW-100; f.threatStatus="MALICIOUS";
        return f;
    }
    private static UrlVisitLog visit() {
        UrlVisitLog v = new UrlVisitLog();
        v.packageName=PKG; v.timestamp=NOW-500; v.domain="private.example"; v.verdict="MALICIOUS";
        return v;
    }
    private static EvidenceCorrelationEngine.Assessment eval(List<FileHashEntry> files,List<UrlVisitLog> visits) {
        return EvidenceCorrelationEngine.evaluate(PKG,files,visits,NOW,1,false,false);
    }
    @Test public void duplicatesDoNotIncreaseRisk() {
        int one = eval(List.of(file()),List.of(visit())).score;
        assertEquals(one,eval(Collections.nCopies(30,file()), Collections.nCopies(30,visit())).score);
        assertTrue(one<=65);
    }
    @Test public void staleUnattributedAndBlockedVisitsAreNotContacts() {
        UrlVisitLog v=visit(); v.wasBlocked=true;
        assertEquals(0,eval(null,List.of(v)).score);
        v.wasBlocked=false; v.timestamp=NOW-2*EvidenceCorrelationEngine.DAY;
        assertEquals(0,eval(null,List.of(v)).score);
        v.timestamp=NOW; v.packageName="wrong.app";
        assertEquals(0,eval(null,List.of(v)).score);
    }
    @Test public void repeatedTrafficDoesNotProveBeaconing() {
        SortedSet<Long> times = new TreeSet<>();
        for (int i=0;i<20;i++) times.add(1234L);
        assertFalse(EvidenceCorrelationEngine.periodic(times));
        for (int i=1;i<7;i++) times.add(1234L+i*60000L);
        assertTrue(EvidenceCorrelationEngine.periodic(times));
        times.add(9999999L);
        assertFalse(EvidenceCorrelationEngine.periodic(times));
    }
    @Test public void oldAppEvidenceDoesNotTransferToNewInstallation() {
        assertEquals("unknown",EvidenceCorrelationEngine.evaluate(PKG,List.of(file()),List.of(visit()),NOW,NOW-1,false,false).verdict);
        assertEquals("unknown",eval(null,null).verdict);
        assertEquals("unknown",EvidenceCorrelationEngine.evaluate(PKG,null,null,NOW,0,true,false).verdict);
    }
    @Test public void overlappingFeedsCannotConfirm() {
        ThreatIntelProvider.ThreatReport r=ThreatIntelProvider.ThreatReport.error("feed",HASH);
        r.isMalicious=true; r.riskScore=95;
        Map<String,ThreatIntelProvider.ThreatReport> inputs=new HashMap<>();
        inputs.put("THREATFOX",r); inputs.put("URLHAUS",r); inputs.put("KOTSAFE",r);
        assertEquals("SUSPICIOUS",ThreatIntelAggregator.combine(HASH,"HASH",inputs).verdict);
        assertEquals("UNKNOWN",ThreatIntelAggregator.combine("mismatch","HASH",inputs).verdict);
        r.exactSampleMatch=true; inputs.put("MB",r);
        assertEquals("MALICIOUS",ThreatIntelAggregator.combine(HASH,"HASH",inputs).verdict);
    }
    @Test public void conflictingFeedsRetainContradiction() {
        ThreatIntelProvider.ThreatReport r=ThreatIntelProvider.ThreatReport.error("feed",HASH);
        r.isSuspicious=true;
        Map<String,ThreatIntelProvider.ThreatReport> votes=new HashMap<>();
        votes.put("VT",r); votes.put("OTX",ThreatIntelProvider.ThreatReport.clean("OTX",HASH,"HASH"));
        assertTrue(ThreatIntelAggregator.combine(HASH,"HASH",votes).details.contains("Conflicting"));
    }
    @Test public void localNamesAreNotExternalIndicators() {
        assertNull(ThreatIntelAggregator.host("myhost.local"));
        assertNull(ThreatIntelAggregator.host("printer"));
        assertEquals("example.org",ThreatIntelAggregator.host("https://EXAMPLE.ORG./private?query=secret"));
    }
    @Test public void deduplicationSeparatesApplications() {
        AntivirusEvidenceItem a = new AntivirusEvidenceItem(), b = new AntivirusEvidenceItem();
        a.sha256=b.sha256=HASH; a.packageName=b.packageName=PKG;
        assertEquals(AntivirusScanEngine.findingKey(a),AntivirusScanEngine.findingKey(b));
        b.packageName="other.app";
        assertNotEquals(AntivirusScanEngine.findingKey(a),AntivirusScanEngine.findingKey(b));
    }
    @Test public void onlySpecificLegacyRulesAreReviewed() {
        assertTrue(SocReview.legacyTitle("JA4 TLS STACK DRIFT"));
        assertFalse(SocReview.legacyTitle("malware and JA4 TLS STACK DRIFT"));
    }
}
