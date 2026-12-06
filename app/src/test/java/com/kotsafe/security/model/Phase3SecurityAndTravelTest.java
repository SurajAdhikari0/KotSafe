package com.kotsafe.security.model;

import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.provider.Settings;

import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import com.kotsafe.security.TestKotSafe;
import com.kotsafe.security.p2p.GatewayPreferenceKeys;
import com.kotsafe.security.p2p.GatewayProfile;
import com.kotsafe.security.p2p.GatewayProfileManager;
import com.kotsafe.security.p2p.GatewayTelemetry;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowPackageManager;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

@RunWith(RobolectricTestRunner.class)
@Config(application = TestKotSafe.class)
public class Phase3SecurityAndTravelTest {

    private Context context;
    private SharedPreferences prefs;

    @Before
    public void setUp() {
        context = ApplicationProvider.getApplicationContext();
        prefs = PreferenceManager.getDefaultSharedPreferences(context);
        prefs.edit().clear().commit();
        GatewayTelemetry.getInstance().resetHostGraceForSwitch();
        GatewayTelemetry.getInstance().setExitNodeIp("");
    }

    @Test
    public void dynamicCloudDelta_loadsMaliciousJa4AndMercenarySpywareDomains() throws Exception {
        String sampleJa4 = "t13d171500_feedcafe1234_998877665544";
        String sampleDomain = "c2-delta-spyware-test.invalid";

        JSONObject delta = new JSONObject();
        delta.put("domains_added", new JSONArray().put(
                new JSONObject()
                        .put("domain", sampleDomain)
                        .put("threat_type", "mercenary_spyware")
                        .put("family", "Pegasus")
                        .put("confidence", 95)
        ));
        delta.put("ja4_added", new JSONArray().put(
                new JSONObject()
                        .put("ja4", sampleJa4)
                        .put("family", "Pegasus Zero-Click Stack")
                        .put("confidence", 92)
        ));

        int added = ThreatFeedSyncManager.applyCloudDeltaIndicators(context, delta);
        assertTrue("Expected dynamic delta indicators to be ingested", added >= 2);

        MercenarySpywareDetector detector = MercenarySpywareDetector.getInstance(context);
        final java.util.List<MercenarySpywareDetector.SpywareAlert> alerts = new java.util.ArrayList<>();
        detector.setListener(alerts::add);
        try {
            // 1) Test dynamically ingested spyware domain
            detector.inspectNetworkFlow(10455, "198.51.100.77", 443, sampleDomain, 256, 512, 5.2f, "");
            assertFalse("Expected dynamic spyware domain alert", alerts.isEmpty());
            assertEquals("PEGASUS_C2_INFRASTRUCTURE", alerts.get(0).threatType);

            // 2) Test dynamically ingested malicious JA4 signature when domain is absent
            alerts.clear();
            detector.inspectNetworkFlow(10455, "198.51.100.78", 443, "", 256, 512, 5.2f, sampleJa4);
            assertFalse("Expected dynamic malicious JA4 alert", alerts.isEmpty());
            assertEquals("MERCENARY_JA4_FINGERPRINT", alerts.get(0).threatType);
            assertTrue(alerts.get(0).severityScore >= 10);
        } finally {
            detector.setListener(null);
        }
    }

    @Test
    public void deviceSecurityEngine_auditsPrivilegeChainOnNonSystemApp() {
        String stealthPkg = "com.stealth.spyware.client";
        ShadowPackageManager spm = Shadows.shadowOf(context.getPackageManager());
        PackageInfo pInfo = new PackageInfo();
        pInfo.packageName = stealthPkg;
        pInfo.applicationInfo = new ApplicationInfo();
        pInfo.applicationInfo.packageName = stealthPkg;
        pInfo.applicationInfo.flags = 0; // non-system third-party app
        pInfo.requestedPermissions = new String[]{"android.permission.SYSTEM_ALERT_WINDOW"};
        spm.installPackage(pInfo);

        String listener = new ComponentName(stealthPkg, stealthPkg + ".NotifService").flattenToString();
        Settings.Secure.putString(context.getContentResolver(), "enabled_notification_listeners", listener);

        DeviceSecurityEngine.DevicePosture posture = DeviceSecurityEngine.evaluate(context);
        assertTrue("Non-system app with Notification Listener + Overlay chain must be flagged",
                posture.stalkerwareThreatCount >= 1);
        assertTrue(posture.highRiskApps.contains(stealthPkg));
    }

    @Test
    public void travelModeToggle_armsHardeningAndPreservesActualExitNodeIpToClient() {
        GatewayProfile homeNode = new GatewayProfile(
                "home1", "India Home",
                "kotsafe-gateway://pair?v=2&room=room_home1&secret=sec_home1&control=https://relay.kotsafe.com",
                "client_room_home1", 1700000000000L, "103.45.67.89", "IN", 1
        );
        GatewayProfileManager.saveProfile(context, homeNode);
        GatewayProfileManager.setActiveProfile(context, homeNode);
        GatewayTelemetry.getInstance().setExitNodeIp("103.45.67.89");
        prefs.edit().putBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, true).commit();

        TravelSecurityProfile.ActivationStatus enabledStatus = TravelSecurityProfile.setEnabled(context, true);
        assertTrue(enabledStatus.travelModeEnabled);
        assertTrue(enabledStatus.directIpBlocked);
        assertTrue(enabledStatus.killSwitchEnabled);
        assertTrue(Prefs.blockDirectIp(prefs));
        assertTrue(Prefs.blockNewApps(prefs));

        // Actual Exit Node IP MUST remain unmasked & visible to the client!
        assertEquals("103.45.67.89", enabledStatus.visibleExitNodeIp);
        assertEquals("103.45.67.89", GatewayTelemetry.getInstance().getExitNodeIp());

        // Disabling restores prior Direct-IP setting while keeping Exit Node IP untouched
        TravelSecurityProfile.ActivationStatus disabledStatus = TravelSecurityProfile.setEnabled(context, false);
        assertFalse(disabledStatus.travelModeEnabled);
        assertFalse(disabledStatus.directIpBlocked);
        assertEquals("103.45.67.89", GatewayTelemetry.getInstance().getExitNodeIp());
    }
}
