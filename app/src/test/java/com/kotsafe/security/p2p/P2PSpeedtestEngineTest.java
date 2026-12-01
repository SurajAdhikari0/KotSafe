/*
 * KotSafe - P2P Mesh Speedtest Engine Unit Tests
 * Copyright 2026 - KotSafe Cyber Security Project
 */

package com.kotsafe.security.p2p;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class P2PSpeedtestEngineTest {

    @Test
    public void testCalculateMedian() {
        // Odd count
        List<Integer> odd = Arrays.asList(45, 12, 80, 20, 33);
        assertEquals(33, P2PSpeedtestEngine.calculateMedian(odd));

        // Even count
        List<Integer> even = Arrays.asList(40, 10, 30, 20);
        assertEquals(25, P2PSpeedtestEngine.calculateMedian(even));

        // Single item
        assertEquals(50, P2PSpeedtestEngine.calculateMedian(Collections.singletonList(50)));

        // Empty list
        assertEquals(0, P2PSpeedtestEngine.calculateMedian(Collections.emptyList()));
        assertEquals(0, P2PSpeedtestEngine.calculateMedian(null));
    }

    @Test
    public void testCalculateJitter() {
        // Sample RTTs: 20, 25, 22, 28
        // Diffs: |25-20|=5, |22-25|=3, |28-22|=6 -> sum = 14 / 3 = 4
        List<Integer> samples = Arrays.asList(20, 25, 22, 28);
        assertEquals(4, P2PSpeedtestEngine.calculateJitter(samples));

        // Stable latency (zero jitter)
        List<Integer> flat = Arrays.asList(30, 30, 30, 30);
        assertEquals(0, P2PSpeedtestEngine.calculateJitter(flat));

        // Single or empty
        assertEquals(0, P2PSpeedtestEngine.calculateJitter(Collections.singletonList(40)));
        assertEquals(0, P2PSpeedtestEngine.calculateJitter(null));
    }

    @Test
    public void testComputeQualityGrade() {
        // Grade A+: low ping, low jitter, zero loss, >25 Mbps
        assertEquals("Grade A+", P2PSpeedtestEngine.computeQualityGrade(25, 4, 0.0f, 35.0f));

        // Grade A: moderate ping, good throughput
        assertEquals("Grade A", P2PSpeedtestEngine.computeQualityGrade(75, 12, 1.0f, 18.0f));

        // Grade B: higher ping, standard browsing
        assertEquals("Grade B", P2PSpeedtestEngine.computeQualityGrade(150, 22, 2.0f, 8.0f));

        // Grade C: high latency
        assertEquals("Grade C", P2PSpeedtestEngine.computeQualityGrade(250, 35, 5.0f, 3.0f));

        // Grade D: packet loss > 10%
        assertEquals("Grade D", P2PSpeedtestEngine.computeQualityGrade(40, 5, 12.0f, 20.0f));

        // Grade D: extreme latency > 450ms
        assertEquals("Grade D", P2PSpeedtestEngine.computeQualityGrade(500, 10, 0.0f, 10.0f));
    }

    @Test
    public void testComputeQualitySummary() {
        String summaryA = P2PSpeedtestEngine.computeQualitySummary("Grade A+");
        assertTrue(summaryA.contains("4K UHD"));

        String summaryD = P2PSpeedtestEngine.computeQualitySummary("Grade D");
        assertTrue(summaryD.contains("Degraded Link"));
    }
}

