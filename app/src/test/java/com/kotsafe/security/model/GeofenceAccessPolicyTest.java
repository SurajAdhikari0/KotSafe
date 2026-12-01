/*
 * KotSafe - Regional Jurisdiction & Geofence Policy Unit Tests
 * Copyright 2026 - KotSafe Cyber Security Project
 */

package com.kotsafe.security.model;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class GeofenceAccessPolicyTest {

    @Test
    public void testRestrictedCountryCodes() {
        // Prohibited countries must evaluate to true
        assertTrue("Pakistan must be restricted", GeofenceAccessPolicy.isCountryRestricted("PK"));
        assertTrue("Bangladesh must be restricted", GeofenceAccessPolicy.isCountryRestricted("BD"));
        assertTrue("China must be restricted", GeofenceAccessPolicy.isCountryRestricted("CN"));
        assertTrue("Afghanistan must be restricted", GeofenceAccessPolicy.isCountryRestricted("AF"));

        // Case insensitivity & whitespace handling
        assertTrue(GeofenceAccessPolicy.isCountryRestricted("pk"));
        assertTrue(GeofenceAccessPolicy.isCountryRestricted(" bd "));
        assertTrue(GeofenceAccessPolicy.isCountryRestricted("Cn"));
        assertTrue(GeofenceAccessPolicy.isCountryRestricted(" af"));
    }

    @Test
    public void testPermittedCountryCodes() {
        // Core permitted jurisdictions
        assertFalse("India must be permitted", GeofenceAccessPolicy.isCountryRestricted("IN"));
        assertFalse("United States must be permitted", GeofenceAccessPolicy.isCountryRestricted("US"));
        assertFalse("United Kingdom must be permitted", GeofenceAccessPolicy.isCountryRestricted("GB"));
        assertFalse("Germany must be permitted", GeofenceAccessPolicy.isCountryRestricted("DE"));
        assertFalse("Singapore must be permitted", GeofenceAccessPolicy.isCountryRestricted("SG"));
        assertFalse("Japan must be permitted", GeofenceAccessPolicy.isCountryRestricted("JP"));
        assertFalse("Australia must be permitted", GeofenceAccessPolicy.isCountryRestricted("AU"));

        // Affluent Gulf / Middle East nations
        assertFalse("UAE must be permitted", GeofenceAccessPolicy.isCountryRestricted("AE"));
        assertFalse("Qatar must be permitted", GeofenceAccessPolicy.isCountryRestricted("QA"));
        assertFalse("Saudi Arabia must be permitted", GeofenceAccessPolicy.isCountryRestricted("SA"));
        assertFalse("Kuwait must be permitted", GeofenceAccessPolicy.isCountryRestricted("KW"));
        assertFalse("Bahrain must be permitted", GeofenceAccessPolicy.isCountryRestricted("BH"));
        assertFalse("Oman must be permitted", GeofenceAccessPolicy.isCountryRestricted("OM"));
    }

    @Test
    public void testRestrictedPhoneNumbers() {
        // Prohibited international dial codes
        assertTrue(GeofenceAccessPolicy.isPhoneRestricted("+92 300 1234567")); // Pakistan
        assertTrue(GeofenceAccessPolicy.isPhoneRestricted("+880 1712 345678")); // Bangladesh
        assertTrue(GeofenceAccessPolicy.isPhoneRestricted("+86 138 0000 0000")); // China
        assertTrue(GeofenceAccessPolicy.isPhoneRestricted("+93 70 123 4567")); // Afghanistan
        assertTrue(GeofenceAccessPolicy.isPhoneRestricted("923001234567"));

        // Permitted dial codes
        assertFalse(GeofenceAccessPolicy.isPhoneRestricted("+91 98765 43210")); // India
        assertFalse(GeofenceAccessPolicy.isPhoneRestricted("+1 415 555 2671")); // US
        assertFalse(GeofenceAccessPolicy.isPhoneRestricted("+971 50 123 4567")); // UAE
        assertFalse(GeofenceAccessPolicy.isPhoneRestricted("+966 50 123 4567")); // Saudi Arabia
        assertFalse(GeofenceAccessPolicy.isPhoneRestricted("+974 3312 3456")); // Qatar
        assertFalse(GeofenceAccessPolicy.isPhoneRestricted("+44 20 7946 0912")); // UK
    }

    @Test
    public void testRestrictedEmailDomains() {
        assertTrue(GeofenceAccessPolicy.isEmailRestricted("user@cyber.gov.pk"));
        assertTrue(GeofenceAccessPolicy.isEmailRestricted("operator@telecom.bd"));
        assertTrue(GeofenceAccessPolicy.isEmailRestricted("admin@service.cn"));
        assertTrue(GeofenceAccessPolicy.isEmailRestricted("contact@portal.af"));

        assertFalse(GeofenceAccessPolicy.isEmailRestricted("user@gmail.com"));
        assertFalse(GeofenceAccessPolicy.isEmailRestricted("security@kotsafe.com"));
        assertFalse(GeofenceAccessPolicy.isEmailRestricted("dev@startup.in"));
        assertFalse(GeofenceAccessPolicy.isEmailRestricted("vip@dubai.ae"));
    }

    @Test
    public void testCountryEmojiAndNames() {
        assertEquals("🇮🇳", GeofenceAccessPolicy.getCountryEmoji("IN"));
        assertEquals("🇺🇸", GeofenceAccessPolicy.getCountryEmoji("US"));
        assertEquals("🇦🇪", GeofenceAccessPolicy.getCountryEmoji("AE"));
        assertEquals("🇸🇦", GeofenceAccessPolicy.getCountryEmoji("SA"));
        assertEquals("India", GeofenceAccessPolicy.getCountryDisplayName("IN"));
        assertEquals("United States", GeofenceAccessPolicy.getCountryDisplayName("US"));
        assertEquals("United Arab Emirates", GeofenceAccessPolicy.getCountryDisplayName("AE"));
    }
}

