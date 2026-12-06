package com.kotsafe.security;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.provider.Settings;

import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import com.kotsafe.security.model.AlertRecord;
import com.kotsafe.security.model.AlertStore;
import com.kotsafe.security.model.AppBaselineDb;
import com.kotsafe.security.model.BackgroundExfiltrationSentinel;
import com.kotsafe.security.model.DeviceSecurityEngine;
import com.kotsafe.security.model.MercenarySpywareDetector;
import com.kotsafe.security.model.Prefs;
import com.kotsafe.security.model.SecurityRulesDb;
import com.kotsafe.security.security.response.ResponseEngine;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowPackageManager;

import java.util.ArrayList;
import java.util.List;

@RunWith(RobolectricTestRunner.class)
@Config(application = TestKotSafe.class)
public class SpywareDefensePhase1And2Test {

    private Context context;

    @Before
    public void setUp() {
        KotSafe.isUnderTest = true;
        context = ApplicationProvider.getApplicationContext();
    }

    @Test
    public void testAppBaselineDbPersistsKnownJa4() {
        AppBaselineDb db = AppBaselineDb.getInstance(context);
        AppBaselineDb.AppProfile prof = new AppBaselineDb.AppProfile();
        prof.packageName = "com.example.ja4test";
        prof.appName = "JA4 Test";
        prof.firstSeen = 1000L;
        prof.lastSeen = 2000L;
        prof.totalFlows = 7;
        prof.knownJa4s.add("t13d1516h2_8daaf6152771_0271701e699e");
        db.saveProfile(prof);

        AppBaselineDb.AppProfile loaded = db.getProfile("com.example.ja4test");
        Assert.assertNotNull(loaded);
        Assert.assertTrue(loaded.isKnownJa4("t13d1516h2_8daaf6152771_0271701e699e"));
        Assert.assertFalse(loaded.isKnownJa4("t12i040200_111111111111_222222222222"));
    }

    @Test
    public void testMercenaryJa4SignatureAndDriftDetection() {
        ShadowPackageManager spm = Shadows.shadowOf(context.getPackageManager());
        PackageInfo pkgInfo = new PackageInfo();
        pkgInfo.packageName = "com.spy.implant";
        ApplicationInfo ai = new ApplicationInfo();
        ai.packageName = "com.spy.implant";
        ai.uid = 10455;
        ai.name = "Implant App";
        pkgInfo.applicationInfo = ai;
        spm.installPackage(pkgInfo);
        spm.setPackagesForUid(10455, "com.spy.implant");

        MercenarySpywareDetector detector = MercenarySpywareDetector.getInstance(context);
        List<MercenarySpywareDetector.SpywareAlert> alerts = new ArrayList<>();
        detector.setListener(alerts::add);

        // 1. Dynamic malicious JA4 hit
        MercenarySpywareDetector.addDynamicMaliciousJa4("t13d090400_feedcafe1234_deadbeef5678", "TestSpywareC2");
        detector.inspectNetworkFlow(10455, "198.51.100.44", 443, "c2-node.example",
                256, 128, 7.8f, "t13d090400_feedcafe1234_deadbeef5678");

        Assert.assertTrue(alerts.stream().anyMatch(a -> "MERCENARY_JA4_FINGERPRINT".equals(a.threatType)));

        // 2. Establish benign JA4 baseline over 5 flows then shift to suspicious raw stack (no SNI + no ALPN)
        alerts.clear();
        spm.setPackagesForUid(10456, "com.clean.notes");
        PackageInfo notesPkg = new PackageInfo();
        notesPkg.packageName = "com.clean.notes";
        notesPkg.applicationInfo = new ApplicationInfo();
        notesPkg.applicationInfo.packageName = "com.clean.notes";
        notesPkg.applicationInfo.uid = 10456;
        spm.installPackage(notesPkg);

        String normalJa4 = "t13d1516h2_8daaf6152771_0271701e699e";
        for (int i = 0; i < 6; i++) {
            detector.inspectNetworkFlow(10456, "93.184.216.34", 443, "notes-sync.example",
                    120, 400, 6.2f, normalJa4);
        }
        detector.inspectNetworkFlow(10456, "203.0.113.99", 8443, "",
                128, 64, 7.9f, "t13i040200_1234567890ab_abcdef123456");

        Assert.assertTrue(alerts.stream().anyMatch(a -> "JA4_TLS_STACK_DRIFT".equals(a.threatType)));
    }

    @Test
    public void testResponseEngineContainsDestinationForBrowserWhilePreservingBrowserApp() {
        ResponseEngine engine = ResponseEngine.getInstance(context);
        SecurityRulesDb rules = SecurityRulesDb.getInstance(context);

        boolean contained = engine.containAppOrDestination(
                "com.android.chrome",
                "evil-c2-dropper.example",
                "Test spyware destination containment"
        );
        Assert.assertTrue(contained);
        Assert.assertNotNull(rules.findBlockRule("evil-c2-dropper.example"));
        Assert.assertNull(rules.findBlockRule("com.android.chrome"));
    }

    @Test
    public void testBackgroundExfiltrationLowAndHighTiers() {
        BackgroundExfiltrationSentinel sentinel = BackgroundExfiltrationSentinel.getInstance(context);
        AlertStore store = AlertStore.getInstance(context);
        store.clearAll();

        sentinel.setScreenOnForTesting(false);
        // Verified essential/browser app should NOT trigger low-tier 2 MB alert
        sentinel.recordAppBytes(10778, "com.android.chrome", 2 * 1024 * 1024L + 1024L);
        Assert.assertFalse(store.getAll().stream().anyMatch(
                r -> "com.android.chrome".equals(r.sourceApp)));

        // Untrusted app crossing 2 MB off-screen triggers MEDIUM suspicious upload alert
        sentinel.recordAppBytes(10777, "com.untrusted.flashlight", 2 * 1024 * 1024L + 1024L);
        AlertRecord lowTier = store.getAll().stream()
                .filter(r -> "com.untrusted.flashlight".equals(r.sourceApp)
                        && r.title != null && r.title.startsWith("Suspicious Screen-Off Upload:"))
                .findFirst()
                .orElse(null);
        Assert.assertNotNull(lowTier);
        Assert.assertEquals(AlertRecord.Severity.MEDIUM, lowTier.severity);

        // Crossing 15 MB triggers HIGH critical exfiltration alert
        sentinel.recordAppBytes(10777, "com.untrusted.flashlight", 14 * 1024 * 1024L);
        AlertRecord highTier = store.getAll().stream()
                .filter(r -> "com.untrusted.flashlight".equals(r.sourceApp)
                        && r.title != null && r.title.startsWith("Background Exfiltration:"))
                .findFirst()
                .orElse(null);
        Assert.assertNotNull(highTier);
        Assert.assertEquals(AlertRecord.Severity.HIGH, highTier.severity);

        sentinel.setScreenOnForTesting(true);
    }

    @Test
    public void testDeviceSecurityEngineAuditsVpnLockdownAndDirectIpPref() {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        Assert.assertFalse(Prefs.blockDirectIp(prefs));
        prefs.edit().putBoolean(Prefs.PREF_BLOCK_DIRECT_IP, true).apply();
        Assert.assertTrue(Prefs.blockDirectIp(prefs));

        Settings.Secure.putString(context.getContentResolver(), "always_on_vpn_app", "");
        Settings.Secure.putInt(context.getContentResolver(), "always_on_vpn_lockdown", 0);
        DeviceSecurityEngine.DevicePosture offPosture = DeviceSecurityEngine.evaluate(context);
        Assert.assertFalse(offPosture.isVpnLockdownEnabled);

        Settings.Secure.putString(context.getContentResolver(), "always_on_vpn_app", context.getPackageName());
        Settings.Secure.putInt(context.getContentResolver(), "always_on_vpn_lockdown", 1);
        DeviceSecurityEngine.DevicePosture onPosture = DeviceSecurityEngine.evaluate(context);
        Assert.assertTrue(onPosture.isVpnLockdownEnabled);
        Assert.assertTrue(onPosture.overallScore > offPosture.overallScore || offPosture.overallScore == 10);
    }
}
