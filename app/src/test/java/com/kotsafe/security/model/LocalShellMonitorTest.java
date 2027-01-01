package com.kotsafe.security.model;

import org.junit.Test;

import java.io.BufferedReader;
import java.io.StringReader;
import java.util.List;

import static org.junit.Assert.assertEquals;

public class LocalShellMonitorTest {

    @Test
    public void parseProcNetTcp_detectsListening8022AndEstablished22() {
        String sample =
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
                "   0: 00000000:1F56 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10431        0 12345 1 00000000 100 0 0 10 0\n" +
                "   1: 4301A8C0:0016 0A01A8C0:D431 01 00000000:00000000 00:00000000 00000000 10431        0 12346 1 00000000 100 0 0 10 0\n" +
                "   2: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10431        0 12347 1 00000000 100 0 0 10 0\n";

        List<LocalShellMonitor.Finding> findings = LocalShellMonitor.parseProcNetTcp(
                new BufferedReader(new StringReader(sample)));

        assertEquals(2, findings.size());
        assertEquals(8022, findings.get(0).port);
        assertEquals("waiting for connection", findings.get(0).stateLabel);
        assertEquals(22, findings.get(1).port);
        assertEquals("active connection", findings.get(1).stateLabel);
    }
}
