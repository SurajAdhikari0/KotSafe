/*
 * KotSafe - P2P Failover, Country Affinity & Strict Regional Interlock Tests
 * Copyright 2026 - KotSafe Cyber Security Project
 */

package com.kotsafe.security.p2p;

import com.kotsafe.security.model.GeofenceAccessPolicy;

import org.json.JSONObject;
import org.junit.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class P2PFailoverAndCountryLockTest {

    @Test
    public void testGatewayProfileSerializationWithCountryAndPriority() {
        GatewayProfile profile = new GatewayProfile(
                "prof_india_home",
                "Home-India-WiFi",
                "kotsafe-gateway://pair?v=2&room=room_1234567890123456&secret=secret_1234567890123456789012345678901234567890&control=https://relay.kotsafe.com",
                "client_room_1234567890123456",
                1700000000000L,
                "103.21.244.1",
                "IN",
                1
        );

        assertEquals("IN", profile.countryCode);
        assertEquals("India", profile.countryName);
        assertEquals(1, profile.priority);
        assertEquals("🇮🇳 India • Priority 1", profile.getCountryBadge());

        // Validate JSON packaging
        JSONObject json = profile.toJson();
        assertNotNull(json);
    }

    @Test
    public void testAutoDetectCountryFromProfileName() {
        assertEquals("IN", GatewayProfileManager.autoDetectCountry("India Home Fiber"));
        assertEquals("IN", GatewayProfileManager.autoDetectCountry("Mumbai-Jio-5G"));
        assertEquals("US", GatewayProfileManager.autoDetectCountry("US East Cloud Node"));
        assertEquals("US", GatewayProfileManager.autoDetectCountry("New York Home VPS"));
        assertEquals("AE", GatewayProfileManager.autoDetectCountry("Dubai Office Gateway"));
        assertEquals("SG", GatewayProfileManager.autoDetectCountry("Singapore Relay"));
        assertEquals("DE", GatewayProfileManager.autoDetectCountry("Frankfurt Server"));
        assertEquals("QA", GatewayProfileManager.autoDetectCountry("Doha Hub"));
        assertEquals("NP", GatewayProfileManager.autoDetectCountry("Kathmandu Home Node"));
        // Unknown or substring-tricky names must never default to IN, US, DE, or SG
        assertEquals("", GatewayProfileManager.autoDetectCountry(null));
        assertEquals("", GatewayProfileManager.autoDetectCountry("Home Office Node"));
        assertEquals("", GatewayProfileManager.autoDetectCountry("Custom Asus Relay"));
        assertEquals("", GatewayProfileManager.autoDetectCountry("Message Gateway"));
    }

    @Test
    public void testUnknownCountryBadgeNeverDefaultsToIndia() {
        GatewayProfile profile = new GatewayProfile("p_unknown", "Home Fiber", "bundle", "token", 1000L, "203.0.113.10");
        assertEquals("🌐 Unknown • Priority 1", profile.getCountryBadge());
    }

    @Test
    public void testIntraCountryFailoverWithStrictCountryLock() {
        List<GatewayProfile> pool = new ArrayList<>();

        GatewayProfile node1India = new GatewayProfile("p1", "Node-India-Home", "bundle1", "token1", 1000L, "103.1.1.1", "IN", 1);
        GatewayProfile node2India = new GatewayProfile("p2", "Node-India-Office", "bundle2", "token2", 1000L, "103.1.1.2", "IN", 2);
        GatewayProfile node3US = new GatewayProfile("p3", "Node-US-Backup", "bundle3", "token3", 1000L, "104.1.1.1", "US", 3);

        pool.add(node1India);
        pool.add(node2India);
        pool.add(node3US);

        // When node1India drops: find candidates in the pool
        // Scenario A: Strict Country Lock is ON (intra-country failover only)
        List<GatewayProfile> intraCandidates = new ArrayList<>();
        for (GatewayProfile p : pool) {
            if (p.id.equals(node1India.id)) continue;
            if (GeofenceAccessPolicy.isCountryRestricted(p.countryCode)) continue;
            if (p.countryCode.equalsIgnoreCase(node1India.countryCode)) {
                intraCandidates.add(p);
            }
        }
        Collections.sort(intraCandidates, Comparator.comparingInt(a -> a.priority));

        assertFalse("Intra-country candidates must not be empty", intraCandidates.isEmpty());
        assertEquals("Must failover to Node-India-Office (same country, lowest priority number)", "p2", intraCandidates.get(0).id);
        assertEquals("IN", intraCandidates.get(0).countryCode);

        // Scenario B: When both India nodes are offline, Strict Country Lock prevents silent switch to US
        List<GatewayProfile> remainingIndia = new ArrayList<>();
        for (GatewayProfile p : pool) {
            if (p.id.equals("p1") || p.id.equals("p2")) continue;
            if (p.countryCode.equalsIgnoreCase("IN")) {
                remainingIndia.add(p);
            }
        }
        assertTrue("No remaining India nodes", remainingIndia.isEmpty());

        // Cross-region backup should find the US node for user prompt
        List<GatewayProfile> crossRegionCandidates = new ArrayList<>();
        for (GatewayProfile p : pool) {
            if (p.id.equals(node1India.id)) continue;
            if (GeofenceAccessPolicy.isCountryRestricted(p.countryCode)) continue;
            if (!p.countryCode.equalsIgnoreCase(node1India.countryCode)) {
                crossRegionCandidates.add(p);
            }
        }
        Collections.sort(crossRegionCandidates, Comparator.comparingInt(a -> a.priority));

        assertFalse(crossRegionCandidates.isEmpty());
        assertEquals("p3", crossRegionCandidates.get(0).id);
        assertEquals("US", crossRegionCandidates.get(0).countryCode);
        assertEquals("Node-US-Backup", crossRegionCandidates.get(0).name);
    }

    @Test
    public void testRestrictedCountryExitNodesDisallowed() {
        assertTrue(GeofenceAccessPolicy.isCountryRestricted("PK"));
        assertTrue(GeofenceAccessPolicy.isCountryRestricted("BD"));
        assertTrue(GeofenceAccessPolicy.isCountryRestricted("CN"));
        assertTrue(GeofenceAccessPolicy.isCountryRestricted("AF"));

        // Permitted nodes
        assertFalse(GeofenceAccessPolicy.isCountryRestricted("IN"));
        assertFalse(GeofenceAccessPolicy.isCountryRestricted("US"));
        assertFalse(GeofenceAccessPolicy.isCountryRestricted("AE"));
        assertFalse(GeofenceAccessPolicy.isCountryRestricted("QA"));
        assertFalse(GeofenceAccessPolicy.isCountryRestricted("SA"));
        assertFalse(GeofenceAccessPolicy.isCountryRestricted("KW"));
    }
}

