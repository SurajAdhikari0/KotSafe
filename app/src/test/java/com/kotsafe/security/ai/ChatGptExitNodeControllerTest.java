package com.kotsafe.security.ai;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import android.content.Context;

import com.kotsafe.security.ai.ChatGptFirewallController.CommandFailureException;

import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;

@RunWith(RobolectricTestRunner.class)
public class ChatGptExitNodeControllerTest {

    private static final class FakeBackend implements ChatGptExitNodeController.Backend {
        boolean restricted;
        boolean clientMode;
        boolean hostConsent = true;
        boolean exitPref;
        boolean running;
        boolean nextRunningAfterStart = true;
        boolean nextRunningAfterStop = false;
        boolean fullPower = true;
        boolean hasLocation = true;
        boolean gpsPref;
        boolean lanPref;
        int starts;
        int stops;

        @Override public boolean isDeviceRestricted(Context c) { return restricted; }
        @Override public boolean isClientModeEnabled(Context c) { return clientMode; }
        @Override public boolean isHostConsentAgreed(Context c) { return hostConsent; }
        @Override public boolean isExitEnabledPref(Context c) { return exitPref; }
        @Override public void setExitEnabledPref(Context c, boolean e) { exitPref = e; }
        @Override public void configureHostCipherIfPresent(Context c) {}
        @Override public boolean isExitServerRunning() { return running; }
        @Override public void startExitNodeService(Context c) { starts++; running = nextRunningAfterStart; }
        @Override public void stopExitNodeService(Context c) { stops++; running = nextRunningAfterStop; }
        @Override public boolean isFullPowerEdition() { return fullPower; }
        @Override public boolean hasLocationPermission(Context c) { return hasLocation; }
        @Override public boolean isShareGpsPref(Context c) { return gpsPref; }
        @Override public void setShareGpsPref(Context c, boolean e) { gpsPref = e; }
        @Override public boolean isLocalNetworkFullPref(Context c) { return lanPref; }
        @Override public void setLocalNetworkFullPref(Context c, boolean e) { lanPref = e; }
        @Override public void sleepMs(long ms) {}
        @Override public long nowSec() { return 100L; }
    }

    @Test
    public void actionIsRegisteredUnderExitNodesAndAlwaysRequiresApproval() {
        assertTrue(ChatGptDeviceAgent.requiresLocalApproval("set_exit_node_state", null));
        ChatGptAccessSettings access = new ChatGptAccessSettings(RuntimeEnvironment.getApplication());
        assertTrue(ChatGptDeviceAgent.requiresLocalApproval("set_exit_node_state", access));
    }

    @Test
    public void enablesAndStopsExitNodeWithVerification() throws Exception {
        FakeBackend b = new FakeBackend();
        JSONObject on = ChatGptExitNodeController.setExitNodeState(
                RuntimeEnvironment.getApplication(),
                new JSONObject().put("enabled", true), 200L, (s, m) -> {}, b);
        assertTrue(on.getBoolean("exit_node_enabled"));
        assertTrue(on.getBoolean("exit_node_running"));
        assertEquals(1, b.starts);

        JSONObject off = ChatGptExitNodeController.setExitNodeState(
                RuntimeEnvironment.getApplication(),
                new JSONObject().put("enabled", false), 200L, (s, m) -> {}, b);
        assertFalse(off.getBoolean("exit_node_enabled"));
        assertFalse(off.getBoolean("exit_node_running"));
        assertEquals(1, b.stops);
    }

    @Test
    public void enforcesConsentClientExclusivityAndGeofenceGuards() throws Exception {
        FakeBackend noConsent = new FakeBackend();
        noConsent.hostConsent = false;
        expectCode("HOST_CONSENT_REQUIRED", new JSONObject().put("enabled", true), noConsent);

        FakeBackend clientOn = new FakeBackend();
        clientOn.clientMode = true;
        expectCode("CLIENT_MODE_ACTIVE", new JSONObject().put("enabled", true), clientOn);

        FakeBackend restricted = new FakeBackend();
        restricted.restricted = true;
        expectCode("GEOFENCE_RESTRICTED", new JSONObject().put("enabled", true), restricted);
    }

    @Test
    public void enforcesGpsEditionAndPermissionAndUpdatesLanFlag() throws Exception {
        FakeBackend std = new FakeBackend();
        std.fullPower = false;
        expectCode("UNSUPPORTED_EDITION", new JSONObject().put("share_gps", true), std);

        FakeBackend noPerm = new FakeBackend();
        noPerm.hasLocation = false;
        expectCode("LOCATION_PERMISSION_REQUIRED", new JSONObject().put("share_gps", true), noPerm);

        FakeBackend ok = new FakeBackend();
        JSONObject res = ChatGptExitNodeController.setExitNodeState(
                RuntimeEnvironment.getApplication(),
                new JSONObject().put("share_gps", true).put("local_network_full", true),
                200L, (s, m) -> {}, ok);
        assertTrue(res.getBoolean("share_gps"));
        assertTrue(res.getBoolean("local_network_full"));
    }

    @Test
    public void rejectsEmptyArguments() throws Exception {
        expectCode("INVALID_ARGUMENTS", new JSONObject(), new FakeBackend());
    }

    private static void expectCode(String expected, JSONObject args, FakeBackend backend) throws Exception {
        try {
            ChatGptExitNodeController.setExitNodeState(
                    RuntimeEnvironment.getApplication(), args, 200L, (s, m) -> {}, backend);
            fail("Expected " + expected);
        } catch (CommandFailureException e) {
            assertEquals(expected, e.errorCode);
        }
    }
}
