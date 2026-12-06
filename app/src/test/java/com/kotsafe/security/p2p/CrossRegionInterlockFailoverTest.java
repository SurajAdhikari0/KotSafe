package com.kotsafe.security.p2p;

import android.app.Notification;
import android.app.NotificationManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;

import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import com.kotsafe.security.ActionReceiver;
import com.kotsafe.security.TestKotSafe;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowNotificationManager;
import org.robolectric.shadows.ShadowPendingIntent;

@RunWith(RobolectricTestRunner.class)
@Config(application = TestKotSafe.class)
public class CrossRegionInterlockFailoverTest {

    private Context context;
    private SharedPreferences prefs;

    @Before
    public void setUp() {
        context = ApplicationProvider.getApplicationContext();
        prefs = PreferenceManager.getDefaultSharedPreferences(context);
        prefs.edit().clear().commit();
        CrossRegionInterlockSentinel.resetAlertStateForTest();
        GatewayTelemetry.getInstance().resetHostGraceForSwitch();
    }

    private GatewayProfile profile(String id, String name, String country, int priority) {
        return new GatewayProfile(
                id,
                name,
                "kotsafe-gateway://pair?v=2&room=room_" + id + "&secret=sec_" + id + "&control=https://relay.kotsafe.com",
                "client_room_" + id,
                1700000000000L,
                "103.1.1." + priority,
                country,
                priority
        );
    }

    @Test
    public void nodeFailure_prefersSameCountrySavedNode_andShowsReplaceButtonNotification() {
        GatewayProfile primaryIn = profile("in1", "India Home", "IN", 1);
        GatewayProfile backupIn = profile("in2", "Mumbai Backup", "IN", 2);
        GatewayProfile backupUs = profile("us1", "US Cloud", "US", 1);

        GatewayProfileManager.saveProfile(context, primaryIn);
        GatewayProfileManager.saveProfile(context, backupIn);
        GatewayProfileManager.saveProfile(context, backupUs);
        GatewayProfileManager.setActiveProfile(context, primaryIn);
        prefs.edit().putBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, true).commit();

        final String[] suggestedId = {null};
        CrossRegionInterlockSentinel.handleNodeFailure(context, new CrossRegionInterlockSentinel.InterlockListener() {
            @Override
            public void onIntraCountryFailover(GatewayProfile oldProfile, GatewayProfile newProfile) {
                suggestedId[0] = newProfile.id;
            }

            @Override
            public void onCrossRegionPromptRequired(GatewayProfile failedProfile, GatewayProfile backupProfile) {}

            @Override
            public void onAllNodesExhausted(GatewayProfile failedProfile) {}
        });

        // Must stay fail-closed (Kill-Switch ON, CLIENT_ENABLED still ON, zero silent direct bypass)
        assertTrue(prefs.getBoolean(GatewayPreferenceKeys.KILL_SWITCH, false));
        assertTrue(prefs.getBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, false));
        assertEquals("in2", suggestedId[0]);

        NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        ShadowNotificationManager shadowNm = Shadows.shadowOf(nm);
        Notification notif = shadowNm.getNotification(CrossRegionInterlockSentinel.NOTIF_ID_INTERLOCK);
        assertNotNull("Failover suggestion notification must be posted", notif);
        assertNotNull(notif.actions);
        assertEquals(2, notif.actions.length);
        assertEquals("Replace", notif.actions[0].title.toString());

        ShadowPendingIntent replacePi = Shadows.shadowOf(notif.actions[0].actionIntent);
        Intent replaceIntent = replacePi.getSavedIntent();
        assertEquals(CrossRegionInterlockSentinel.ACTION_SWITCH_REGION, replaceIntent.getAction());
        assertEquals("in2", replaceIntent.getStringExtra(CrossRegionInterlockSentinel.EXTRA_TARGET_PROFILE_ID));

        String bigText = String.valueOf(notif.extras.getCharSequence(Notification.EXTRA_BIG_TEXT));
        assertTrue("Notification should suggest same-country node name", bigText.contains("Mumbai Backup"));
    }

    @Test
    public void nodeFailure_fallsBackToOtherCountrySavedNode_whenSameCountryUnavailable() {
        GatewayProfile primaryIn = profile("in1", "India Home", "IN", 1);
        GatewayProfile backupSg = profile("sg1", "Singapore Backup", "SG", 2);

        GatewayProfileManager.saveProfile(context, primaryIn);
        GatewayProfileManager.saveProfile(context, backupSg);
        GatewayProfileManager.setActiveProfile(context, primaryIn);
        prefs.edit().putBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, true).commit();

        CrossRegionInterlockSentinel.handleNodeFailure(context, null);

        assertTrue(prefs.getBoolean(GatewayPreferenceKeys.KILL_SWITCH, false));
        NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        Notification notif = Shadows.shadowOf(nm).getNotification(CrossRegionInterlockSentinel.NOTIF_ID_INTERLOCK);
        assertNotNull(notif);
        assertEquals("Replace", notif.actions[0].title.toString());

        Intent replaceIntent = Shadows.shadowOf(notif.actions[0].actionIntent).getSavedIntent();
        assertEquals("sg1", replaceIntent.getStringExtra(CrossRegionInterlockSentinel.EXTRA_TARGET_PROFILE_ID));
    }

    @Test
    public void nodeFailure_withNoSavedBackup_staysBlockedAndNotifies() {
        GatewayProfile onlyNode = profile("in1", "India Only", "IN", 1);
        GatewayProfileManager.saveProfile(context, onlyNode);
        GatewayProfileManager.setActiveProfile(context, onlyNode);
        prefs.edit().putBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, true).commit();

        final boolean[] exhausted = {false};
        CrossRegionInterlockSentinel.handleNodeFailure(context, new CrossRegionInterlockSentinel.InterlockListener() {
            @Override public void onIntraCountryFailover(GatewayProfile oldProfile, GatewayProfile newProfile) {}
            @Override public void onCrossRegionPromptRequired(GatewayProfile failedProfile, GatewayProfile backupProfile) {}
            @Override public void onAllNodesExhausted(GatewayProfile failedProfile) { exhausted[0] = true; }
        });

        assertTrue(exhausted[0]);
        assertTrue(prefs.getBoolean(GatewayPreferenceKeys.KILL_SWITCH, false));
        assertTrue(prefs.getBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, false));

        NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        Notification notif = Shadows.shadowOf(nm).getNotification(CrossRegionInterlockSentinel.NOTIF_ID_INTERLOCK);
        assertNotNull(notif);
        String title = String.valueOf(notif.extras.getCharSequence(Notification.EXTRA_TITLE));
        assertTrue(title.contains("Traffic Blocked"));
        assertEquals("Stay Blocked", notif.actions[0].title.toString());
    }

    @Test
    public void tappingReplaceAction_switchesActiveExitNodeAndClearsOldOfflineBlock() {
        GatewayProfile primaryIn = profile("in1", "India Home", "IN", 1);
        GatewayProfile backupIn = profile("in2", "Mumbai Backup", "IN", 2);
        GatewayProfileManager.saveProfile(context, primaryIn);
        GatewayProfileManager.saveProfile(context, backupIn);
        GatewayProfileManager.setActiveProfile(context, primaryIn);
        prefs.edit().putBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, true).commit();

        // Simulate old node dropping offline explicitly before failover
        GatewayTelemetry.getInstance().setHostOnline(false);
        assertFalse(GatewayTelemetry.getInstance().isHostReachableOrGrace());

        CrossRegionInterlockSentinel.handleNodeFailure(context, null);
        NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        Notification notif = Shadows.shadowOf(nm).getNotification(CrossRegionInterlockSentinel.NOTIF_ID_INTERLOCK);
        Intent replaceIntent = Shadows.shadowOf(notif.actions[0].actionIntent).getSavedIntent();

        new ActionReceiver().onReceive(context, replaceIntent);

        assertEquals("in2", GatewayProfileManager.getActiveProfileId(context));
        assertTrue(prefs.getBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, false));
        assertTrue("Switching node must reset old host explicit-offline block",
                GatewayTelemetry.getInstance().isHostReachableOrGrace());
        assertNull("Outage notification must dismiss after Replace",
                Shadows.shadowOf(nm).getNotification(CrossRegionInterlockSentinel.NOTIF_ID_INTERLOCK));
    }

    @Test
    public void tappingWaitAction_keepsKillSwitchEngagedAndSuppressesRepeatPopup() {
        GatewayProfile primaryIn = profile("in1", "India Home", "IN", 1);
        GatewayProfile backupIn = profile("in2", "Mumbai Backup", "IN", 2);
        GatewayProfileManager.saveProfile(context, primaryIn);
        GatewayProfileManager.saveProfile(context, backupIn);
        GatewayProfileManager.setActiveProfile(context, primaryIn);
        prefs.edit().putBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, true).commit();

        CrossRegionInterlockSentinel.handleNodeFailure(context, null);
        NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        Notification notif = Shadows.shadowOf(nm).getNotification(CrossRegionInterlockSentinel.NOTIF_ID_INTERLOCK);
        Intent waitIntent = Shadows.shadowOf(notif.actions[1].actionIntent).getSavedIntent();

        new ActionReceiver().onReceive(context, waitIntent);

        assertTrue(prefs.getBoolean(GatewayPreferenceKeys.KILL_SWITCH, false));
        assertTrue(prefs.getBoolean(GatewayPreferenceKeys.CLIENT_ENABLED, false));
        assertNull(Shadows.shadowOf(nm).getNotification(CrossRegionInterlockSentinel.NOTIF_ID_INTERLOCK));

        // Repeat outage signal for the same outage episode shouldn't spam notification after user tapped Wait
        CrossRegionInterlockSentinel.handleNodeFailure(context, null);
        assertNull(Shadows.shadowOf(nm).getNotification(CrossRegionInterlockSentinel.NOTIF_ID_INTERLOCK));
    }

    @Test
    public void nodeFailure_skipsOfflineSameCountryNode_andSuggestsLiveOnlineBackup_keepingExitIpVisible() {
        GatewayProfile primaryIn = profile("in1", "India Home", "IN", 1);
        GatewayProfile offlineBackupIn = profile("in2", "Offline Office", "IN", 2);
        GatewayProfile onlineBackupIn = profile("in3", "Live Studio Node", "IN", 3);
        onlineBackupIn.exitIp = "49.36.99.77";

        GatewayProfileManager.saveProfile(context, primaryIn);
        GatewayProfileManager.saveProfile(context, offlineBackupIn);
        GatewayProfileManager.saveProfile(context, onlineBackupIn);
        GatewayProfileManager.setActiveProfile(context, primaryIn);

        try {
            CrossRegionInterlockSentinel.setNodeReachabilityProbeForTest((ctx, cand) -> {
                if ("in2".equals(cand.id)) return Boolean.FALSE;
                if ("in3".equals(cand.id)) return Boolean.TRUE;
                return null;
            });

            CrossRegionInterlockSentinel.ReplacementSuggestion suggestion =
                    CrossRegionInterlockSentinel.resolveSuggestedReplacement(context, primaryIn);
            assertNotNull(suggestion.suggestedProfile);
            assertTrue(suggestion.sameCountry);
            assertEquals("in3", suggestion.suggestedProfile.id);

            CrossRegionInterlockSentinel.executeCrossRegionSwitch(context, "in3");
            assertEquals("49.36.99.77", GatewayTelemetry.getInstance().getExitNodeIp());
        } finally {
            CrossRegionInterlockSentinel.setNodeReachabilityProbeForTest(null);
        }
    }
}
