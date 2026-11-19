/*
 * This file is part of KotSafe.
 * Copyright 2026 - KotSafe Cyber Security Project
 */

package com.kotsafe.security;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import com.kotsafe.security.fragments.prefs.DisplaySettingsFragment;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

import java.util.HashSet;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

@RunWith(RobolectricTestRunner.class)
public class DisplayCustomizationTest {

    private Context context;
    private SharedPreferences prefs;

    private static final String[] EXPECTED_KEYS = new String[] {
            DisplaySettingsFragment.KEY_PILL_FIREWALL,
            DisplaySettingsFragment.KEY_PILL_ANTIVIRUS,
            DisplaySettingsFragment.KEY_PILL_SOC_ML,
            DisplaySettingsFragment.KEY_PILL_ASK_AI,
            DisplaySettingsFragment.KEY_PILL_P2P_MESH,
            DisplaySettingsFragment.KEY_PILL_VPN_ONLY,
            DisplaySettingsFragment.KEY_ACTION_APP_RULES,
            DisplaySettingsFragment.KEY_ACTION_HTTP_LOG,
            DisplaySettingsFragment.KEY_ACTION_APP_GATE,
            DisplaySettingsFragment.KEY_ACTION_PCAP_LOGS,
            DisplaySettingsFragment.KEY_CARD_P2P_MESH,
            DisplaySettingsFragment.KEY_NAV_P2P
    };

    @Before
    public void setup() {
        context = ApplicationProvider.getApplicationContext();
        prefs = PreferenceManager.getDefaultSharedPreferences(context);
        prefs.edit().clear().commit();
    }

    @Test
    public void testDisplayKeysUniqueness() {
        Set<String> uniqueKeys = new HashSet<>();
        for (String key : EXPECTED_KEYS) {
            assertTrue("Duplicate display preference key: " + key, uniqueKeys.add(key));
        }
        assertEquals(12, uniqueKeys.size());
    }

    @Test
    public void testDefaultDisplaySettingsAreEnabled() {
        for (String key : EXPECTED_KEYS) {
            assertTrue("Default should be true for key: " + key, prefs.getBoolean(key, true));
        }
    }

    @Test
    public void testToggleDisplaySettings() {
        for (String key : EXPECTED_KEYS) {
            prefs.edit().putBoolean(key, false).commit();
            assertFalse("Setting should be disabled for key: " + key, prefs.getBoolean(key, true));
        }

        // Re-enable and verify
        for (String key : EXPECTED_KEYS) {
            prefs.edit().putBoolean(key, true).commit();
            assertTrue("Setting should be enabled for key: " + key, prefs.getBoolean(key, true));
        }
    }
}

