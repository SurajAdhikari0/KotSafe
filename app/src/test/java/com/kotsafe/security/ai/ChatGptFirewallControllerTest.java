package com.kotsafe.security.ai;

import android.content.Context;
import androidx.test.core.app.ApplicationProvider;

import com.kotsafe.security.TestKotSafe;
import com.kotsafe.security.ai.ChatGptAccessSettings.Capability;
import com.kotsafe.security.ai.ChatGptFirewallController.CommandFailureException;

import org.json.JSONObject;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(application = TestKotSafe.class)
public class ChatGptFirewallControllerTest {
    private Context context;
    private ChatGptAccessSettings access;

    private static final class FakeBackend implements ChatGptFirewallController.Backend {
        boolean captureActive = false;
        boolean firewallRunning = false;
        boolean captureError = false;
        boolean rootOrPcap = false;
        boolean firewallPref = false;
        boolean localNetworkGranted = true;
        boolean osVpnConsentNeeded = false;
        boolean startActivatesFirewall = true;
        CommandFailureException startException = null;
        long now = 1_800_000_000L;

        @Override public boolean isCaptureActive() { return captureActive; }
        @Override public boolean isFirewallRunning() { return captureActive && firewallRunning; }
        @Override public boolean hasCaptureError() { return captureError; }
        @Override public boolean isRootOrPcapMode(Context context) { return rootOrPcap; }
        @Override public boolean isFirewallPrefEnabled(Context context) { return firewallPref; }
        @Override public void setFirewallPrefEnabled(Context context, boolean enabled) { firewallPref = enabled; }
        @Override public void setFirewallEnabled(boolean enabled) { firewallRunning = enabled; }
        @Override public boolean hasLocalNetworkPermission(Context context) { return localNetworkGranted; }
        @Override public boolean needsOsVpnConsent(Context context) { return osVpnConsentNeeded; }
        @Override public void startVpnCaptureService(Context context) throws CommandFailureException {
            if (startException != null) throw startException;
            captureActive = true;
            if (startActivatesFirewall && firewallPref) firewallRunning = true;
        }
        @Override public void stopVpnCaptureService() { captureActive = false; firewallRunning = false; }
        @Override public void sleepMs(long ms) {}
        @Override public long nowSec() { return now; }
    }

    @Before
    public void setUp() {
        context = ApplicationProvider.getApplicationContext();
        context.getSharedPreferences("chatgpt_access_choices", Context.MODE_PRIVATE).edit().clear().commit();
        access = new ChatGptAccessSettings(context);
        access.setSelected(Capability.FIREWALL, true);
        access.setSelected(Capability.VPN, true);
    }

    @Test
    public void enablesFirewallByStartingVpnWhenConsentAlreadyGranted() throws Exception {
        FakeBackend backend = new FakeBackend();
        List<String> stages = new ArrayList<>();

        JSONObject result = ChatGptFirewallController.setFirewallState(
                context, true, backend.now + 60, access, (s, d) -> stages.add(s), backend);

        assertTrue(result.getBoolean("firewall_engine_running"));
        assertTrue(result.getBoolean("vpn_capture_active"));
        assertTrue(result.getBoolean("started_vpn_capture"));
        assertTrue(result.getBoolean("firewall_pref_enabled"));
        assertEquals(List.of("EXECUTING", "VERIFYING"), stages);
    }

    @Test
    public void failsDeterministicallyWhenOsVpnConsentMissing() {
        FakeBackend backend = new FakeBackend();
        backend.osVpnConsentNeeded = true;
        try {
            ChatGptFirewallController.setFirewallState(context, true, backend.now + 60, access, null, backend);
            fail("Expected CommandFailureException");
        } catch (CommandFailureException ex) {
            assertEquals("FAILED", ex.terminalStatus);
            assertEquals("VPN_CONSENT_REQUIRED", ex.errorCode);
        } catch (Exception other) {
            fail("Unexpected exception: " + other);
        }
    }

    @Test
    public void failsDeterministicallyWhenVpnCapabilityDisabledAndCaptureStopped() {
        FakeBackend backend = new FakeBackend();
        access.setSelected(Capability.VPN, false);
        try {
            ChatGptFirewallController.setFirewallState(context, true, backend.now + 60, access, null, backend);
            fail("Expected CommandFailureException");
        } catch (CommandFailureException ex) {
            assertEquals("FAILED", ex.terminalStatus);
            assertEquals("VPN_PERMISSION_NOT_GRANTED", ex.errorCode);
        } catch (Exception other) {
            fail("Unexpected exception: " + other);
        }
    }

    @Test
    public void failsDeterministicallyWhenLocalNetworkOrRootModeOrBackgroundBlocked() {
        FakeBackend backend = new FakeBackend();
        backend.localNetworkGranted = false;
        try {
            ChatGptFirewallController.setFirewallState(context, true, backend.now + 60, access, null, backend);
            fail("Expected LOCAL_NETWORK_PERMISSION_MISSING");
        } catch (CommandFailureException ex) {
            assertEquals("FAILED", ex.terminalStatus);
            assertEquals("LOCAL_NETWORK_PERMISSION_MISSING", ex.errorCode);
        } catch (Exception e) { fail(); }

        backend.localNetworkGranted = true;
        backend.rootOrPcap = true;
        try {
            ChatGptFirewallController.setFirewallState(context, true, backend.now + 60, access, null, backend);
            fail("Expected FIREWALL_UNSUPPORTED_MODE");
        } catch (CommandFailureException ex) {
            assertEquals("FAILED", ex.terminalStatus);
            assertEquals("FIREWALL_UNSUPPORTED_MODE", ex.errorCode);
        } catch (Exception e) { fail(); }

        backend.rootOrPcap = false;
        backend.startException = new CommandFailureException("FAILED", "BACKGROUND_FGS_START_BLOCKED", "Blocked");
        try {
            ChatGptFirewallController.setFirewallState(context, true, backend.now + 60, access, null, backend);
            fail("Expected BACKGROUND_FGS_START_BLOCKED");
        } catch (CommandFailureException ex) {
            assertEquals("FAILED", ex.terminalStatus);
            assertEquals("BACKGROUND_FGS_START_BLOCKED", ex.errorCode);
        } catch (Exception e) { fail(); }
    }

    @Test
    public void disablesFirewallAndVerifiesStopped() throws Exception {
        FakeBackend backend = new FakeBackend();
        backend.captureActive = true;
        backend.firewallPref = true;
        backend.firewallRunning = true;

        JSONObject result = ChatGptFirewallController.setFirewallState(
                context, false, backend.now + 60, access, null, backend);

        assertFalse(result.getBoolean("firewall_engine_running"));
        assertFalse(result.getBoolean("firewall_pref_enabled"));
        assertTrue(result.getBoolean("vpn_capture_active"));
    }
}
