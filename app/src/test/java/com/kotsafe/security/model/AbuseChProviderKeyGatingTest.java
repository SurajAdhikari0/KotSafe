/*
 * This file is part of KotSafe.
 * Copyright 2026 - KotSafe Cyber Security Project
 * GPL-3.0 License — see <http://www.gnu.org/licenses/>
 */

package com.kotsafe.security.model;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.lang.reflect.Field;
import java.util.List;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33)
public class AbuseChProviderKeyGatingTest {

    private Context mContext;
    private SharedPreferences mPrefs;

    @Before
    public void setUp() throws Exception {
        resetRouterSingleton();
        mContext = ApplicationProvider.getApplicationContext();
        mPrefs = PreferenceManager.getDefaultSharedPreferences(mContext);
        mPrefs.edit().clear().commit();
    }

    @After
    public void tearDown() throws Exception {
        resetRouterSingleton();
    }

    private static void resetRouterSingleton() throws Exception {
        Field f = ThreatIntelRouter.class.getDeclaredField("sInstance");
        f.setAccessible(true);
        f.set(null, null);
    }

    @Test
    public void emptyOrMissingKeysDisableDirectAbuseChQueries() {
        ThreatFoxProvider threatFox = new ThreatFoxProvider(mContext);
        URLhausProvider urlhaus = new URLhausProvider(mContext);
        MalwareBazaarProvider malwareBazaar = new MalwareBazaarProvider(mContext);

        assertFalse(threatFox.isAvailable());
        assertFalse(urlhaus.isAvailable());
        assertFalse(malwareBazaar.isAvailable());

        assertNull(threatFox.queryIp("203.0.113.10"));
        assertNull(threatFox.queryDomain("example.com"));
        assertNull(threatFox.queryHash("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));

        assertNull(urlhaus.queryUrl("https://example.com/payload.bin"));
        assertNull(urlhaus.queryDomain("example.com"));
        assertNull(urlhaus.queryHash("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));

        assertNull(malwareBazaar.queryHash("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    }

    @Test
    public void whitespaceOnlyKeysAreTreatedAsMissing() {
        mPrefs.edit()
                .putString(ThreatFoxProvider.PREF_THREATFOX_KEY, "   \t  ")
                .putString(URLhausProvider.PREF_URLHAUS_KEY, " ")
                .putString(MalwareBazaarProvider.PREF_MB_KEY, "\n")
                .commit();

        assertFalse(new ThreatFoxProvider(mContext).isAvailable());
        assertFalse(new URLhausProvider(mContext).isAvailable());
        assertFalse(new MalwareBazaarProvider(mContext).isAvailable());
    }

    @Test
    public void routerKeepsKotSafeCloudActiveWhenNoPersonalAbuseChKeysConfigured() {
        ThreatIntelRouter router = ThreatIntelRouter.getInstance(mContext);
        router.refresh();
        List<String> active = router.getActiveProviderNames();

        assertTrue(active.contains("KotSafe Cloud Intelligence"));
        assertFalse(active.contains("ThreatFox (Abuse.ch)"));
        assertFalse(active.contains("URLhaus (Abuse.ch)"));
        assertFalse(active.contains("MalwareBazaar"));
    }

    @Test
    public void configuredKeysEnableProvidersUnlessExplicitlyDisabled() {
        mPrefs.edit()
                .putString(ThreatFoxProvider.PREF_THREATFOX_KEY, "tf-test-key")
                .putString(URLhausProvider.PREF_URLHAUS_KEY, "uh-test-key")
                .putString(MalwareBazaarProvider.PREF_MB_KEY, "mb-test-key")
                .commit();

        ThreatFoxProvider threatFox = new ThreatFoxProvider(mContext);
        URLhausProvider urlhaus = new URLhausProvider(mContext);
        MalwareBazaarProvider malwareBazaar = new MalwareBazaarProvider(mContext);

        assertTrue(threatFox.isAvailable());
        assertTrue(urlhaus.isAvailable());
        assertTrue(malwareBazaar.isAvailable());

        ThreatIntelRouter router = ThreatIntelRouter.getInstance(mContext);
        router.refresh();
        List<String> active = router.getActiveProviderNames();
        assertTrue(active.contains("ThreatFox (Abuse.ch)"));
        assertTrue(active.contains("URLhaus (Abuse.ch)"));
        assertTrue(active.contains("MalwareBazaar"));

        mPrefs.edit()
                .putBoolean(ThreatFoxProvider.PREF_THREATFOX_ENABLED, false)
                .putBoolean(URLhausProvider.PREF_URLHAUS_ENABLED, false)
                .commit();

        assertFalse(threatFox.isAvailable());
        assertFalse(urlhaus.isAvailable());
    }
}
