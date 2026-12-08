/*
 * This file is part of KotSafe.
 * Copyright 2026 - KotSafe Cyber Security Project
 * GPL-3.0 License — see <http://www.gnu.org/licenses/>
 */

package com.kotsafe.security.model;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.HashMap;
import java.util.Map;

public class CloudSyncGeoEnrichmentTest {

    @Test
    public void normalizeIpLiteralStripsPortsAndBracketsWithoutDns() {
        assertEquals("198.51.100.42", CloudSyncManager.normalizeIpLiteral("198.51.100.42"));
        assertEquals("198.51.100.42", CloudSyncManager.normalizeIpLiteral(" 198.51.100.42:443 "));
        assertEquals("2001:db8::1", CloudSyncManager.normalizeIpLiteral("[2001:db8::1]:8443"));
        assertEquals("2001:4860:4860::8888", CloudSyncManager.normalizeIpLiteral("2001:4860:4860::8888"));

        // Hostnames must never trigger DNS lookups
        assertNull(CloudSyncManager.normalizeIpLiteral("malicious.example.com"));
        assertNull(CloudSyncManager.normalizeIpLiteral("malicious.example.com:443"));
        assertNull(CloudSyncManager.normalizeIpLiteral("999.999.999.999"));
        assertNull(CloudSyncManager.normalizeIpLiteral(""));
        assertNull(CloudSyncManager.normalizeIpLiteral(null));
    }

    @Test
    public void extractExplicitCountryCodeValidatesIso2AndRejectsPlaceholders() {
        Map<String, Object> details = new HashMap<>();
        details.put("countryCode", " in ");
        assertEquals("IN", CloudSyncManager.extractExplicitCountryCode(details));

        details.clear();
        details.put("geoCountryCode", "de");
        assertEquals("DE", CloudSyncManager.extractExplicitCountryCode(details));

        details.clear();
        details.put("country_code", "XX");
        assertNull(CloudSyncManager.extractExplicitCountryCode(details));

        details.put("country_code", "USA");
        assertNull(CloudSyncManager.extractExplicitCountryCode(details));
    }

    @Test
    public void incidentTelemetrySourceExcludesBulkFeedImports() {
        assertTrue(SecurityBlocklistManager.isIncidentTelemetrySource("USER"));
        assertTrue(SecurityBlocklistManager.isIncidentTelemetrySource("AI_INVESTIGATOR"));
        assertTrue(SecurityBlocklistManager.isIncidentTelemetrySource("RESPONSE_ENGINE"));
        assertTrue(SecurityBlocklistManager.isIncidentTelemetrySource("HEURISTIC"));

        assertFalse(SecurityBlocklistManager.isIncidentTelemetrySource("KotSafe Cloud"));
        assertFalse(SecurityBlocklistManager.isIncidentTelemetrySource("URLhaus Feed"));
        assertFalse(SecurityBlocklistManager.isIncidentTelemetrySource("ThreatFox Feed"));
        assertFalse(SecurityBlocklistManager.isIncidentTelemetrySource("Mesh:peer1"));
        assertFalse(SecurityBlocklistManager.isIncidentTelemetrySource(""));
        assertFalse(SecurityBlocklistManager.isIncidentTelemetrySource(null));
    }

    @Test
    public void geofencePolicyPermitsGlobalRegionsAndBlocksRestrictedOnes() {
        assertTrue(CloudSyncManager.isPermittedClientOrGatewayCountry("in"));
        assertTrue(CloudSyncManager.isPermittedClientOrGatewayCountry("np"));
        assertTrue(CloudSyncManager.isPermittedClientOrGatewayCountry("us"));
        assertTrue(CloudSyncManager.isPermittedClientOrGatewayCountry("ae"));
        assertTrue(CloudSyncManager.isPermittedClientOrGatewayCountry("de"));

        assertFalse(CloudSyncManager.isPermittedClientOrGatewayCountry("PK"));
        assertFalse(CloudSyncManager.isPermittedClientOrGatewayCountry("bd"));
        assertFalse(CloudSyncManager.isPermittedClientOrGatewayCountry("cn"));
        assertFalse(CloudSyncManager.isPermittedClientOrGatewayCountry("af"));
        assertFalse(CloudSyncManager.isPermittedClientOrGatewayCountry("XX"));
        assertFalse(CloudSyncManager.isPermittedClientOrGatewayCountry(null));
    }
}
