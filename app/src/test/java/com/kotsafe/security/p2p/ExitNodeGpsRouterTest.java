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
}

