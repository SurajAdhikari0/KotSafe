package com.kotsafe.security.model;

import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class BehavioralAnalysisTest {
    private static final long NOW = 200000000L;
    private static UrlVisitLog visit(int seconds,String domain,boolean blocked) {
        UrlVisitLog v = new UrlVisitLog();
        v.packageName = "test.client";
        v.timestamp = NOW - seconds*1000L;
        v.domain = domain;
        v.verdict = "SUSPICIOUS";
        v.wasBlocked = blocked;
        return v;
    }
    private static EvidenceCorrelationEngine.Assessment assess(List<UrlVisitLog> visits) {
        return EvidenceCorrelationEngine.evaluate("test.client",null,visits,NOW,NOW-600000,true,false);
    }
    @Test public void burstAddsExplanationButNoVotes() {
        List<UrlVisitLog> visits = new ArrayList<>();
        for (int i=0;i<8;i++) visits.add(visit(i*8,"one.example",false));
        EvidenceCorrelationEngine.Assessment single = assess(visits.subList(0,1)), burst = assess(visits);
        assertTrue(burst.support.toString().contains("8 visits"));
        assertEquals(single.score,burst.score);
        assertEquals(single.confidence,burst.confidence);
        assertEquals(single.verdict,burst.verdict);
        assertFalse(assess(Collections.nCopies(100,visits.get(0))).support.toString().contains("8 visits"));
    }
    @Test public void retriesNeverCountAsSuccessfulContact() {
        List<UrlVisitLog> visits = new ArrayList<>();
        for (int i=0;i<8;i++) visits.add(visit(i*5,"one.example",true));
        EvidenceCorrelationEngine.Assessment a = assess(visits);
        assertTrue(a.support.toString().contains("blocked attempts"));
        assertFalse(a.support.toString().contains("8 visits"));
        assertEquals(10,a.score);
        assertEquals("unknown",a.verdict);
    }
    @Test public void multipleHostsRequireOneInstallationAndTimeWindow() {
        List<UrlVisitLog> v = new ArrayList<>();
        for (int i=0;i<4;i++) v.add(visit(i*100,i+".example",false));
        assertTrue(assess(v).support.toString().contains("4 distinct"));
        v.get(3).timestamp--;
        assertFalse(assess(v).support.toString().contains("4 distinct"));
        v.get(3).timestamp=NOW;
        v.get(3).packageName="different.client";
        assertFalse(assess(v).support.toString().contains("4 distinct"));
        v.set(3,visit(5,"0.EXAMPLE",false));
        assertFalse(assess(v).support.toString().contains("4 distinct"));
        v.set(3,visit(5,"four.example",false));
        v.get(3).verdict=null;
        assertFalse(assess(v).support.toString().contains("4 distinct"));
    }
}
