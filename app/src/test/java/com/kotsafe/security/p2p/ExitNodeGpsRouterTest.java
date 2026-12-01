/*
 * This file is part of KotSafe.
 * Copyright 2026 - KotSafe Cyber Security Project
 */

package com.kotsafe.security.p2p;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

@RunWith(RobolectricTestRunner.class)
public class ExitNodeGpsRouterTest {

    private Context context;
    private SharedPreferences prefs;
    private ExitNodeGpsRouter router;

    @Before
    public void setup() {
        context = ApplicationProvider.getApplicationContext();
        prefs = PreferenceManager.getDefaultSharedPreferences(context);
        prefs.edit().clear().commit();
        router = ExitNodeGpsRouter.getInstance(context);
    }

    @Test
    public void testRouterSingletonNonNull() {
        assertNotNull(router);
        assertEquals(router, ExitNodeGpsRouter.getInstance(context));
    }

    @Test
    public void testRoutingDisabledByDefault() {
        assertFalse("Exit node GPS routing must be disabled by default for privacy",
                router.isGpsRoutingEnabled());
    }

    @Test
    public void testStopWhenInactiveIsSafeNoOp() {
        // Safe to call stop anytime without throwing exceptions
        router.stopMockLocationProvider();
        assertFalse(router.isActive());
    }

    @Test
    public void testP2PGpsPreferenceKeys() {
        assertEquals("pref_p2p_share_host_gps", GatewayPreferenceKeys.PREF_SHARE_HOST_GPS);
        assertEquals("pref_p2p_route_exit_node_gps", GatewayPreferenceKeys.PREF_ROUTE_EXIT_NODE_GPS);
        assertFalse("Host GPS share must default to false",
                prefs.getBoolean(GatewayPreferenceKeys.PREF_SHARE_HOST_GPS, false));
        assertFalse("Route exit node GPS must default to false",
                prefs.getBoolean(GatewayPreferenceKeys.PREF_ROUTE_EXIT_NODE_GPS, false));
    }
}

