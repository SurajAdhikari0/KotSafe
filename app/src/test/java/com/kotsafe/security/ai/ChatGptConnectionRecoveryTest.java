package com.kotsafe.security.ai;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;

@RunWith(RobolectricTestRunner.class)
public class ChatGptConnectionRecoveryTest {

    @Test
    public void exponentialBackoffScalesAndCapsAt300Seconds() {
        assertEquals(0, ChatGptDeviceAgent.computeBackoffSeconds(0));
        assertEquals(5, ChatGptDeviceAgent.computeBackoffSeconds(1));
        assertEquals(10, ChatGptDeviceAgent.computeBackoffSeconds(2));
        assertEquals(20, ChatGptDeviceAgent.computeBackoffSeconds(3));
        assertEquals(40, ChatGptDeviceAgent.computeBackoffSeconds(4));
        assertEquals(80, ChatGptDeviceAgent.computeBackoffSeconds(5));
        assertEquals(160, ChatGptDeviceAgent.computeBackoffSeconds(6));
        assertEquals(300, ChatGptDeviceAgent.computeBackoffSeconds(7));
        assertEquals(300, ChatGptDeviceAgent.computeBackoffSeconds(12));
    }

    @Test
    public void diagnosticsSnapshotNeverExposesCredentials() {
        Context ctx = RuntimeEnvironment.getApplication();
        ChatGptDeviceAgent.ConnectionDiagnostics diag = ChatGptDeviceAgent.getDiagnostics(ctx);
        assertNotNull(diag);
        assertNotNull(diag.registrationStatus);
        assertNotNull(diag.authStatus);
        assertNotNull(diag.serverUrl);
        assertFalse(diag.lastError.contains("Bearer"));
        assertFalse(diag.lastError.contains("device_token"));
    }

    @Test
    public void invalidOrCorruptedSessionClearsCleanly() {
        Context ctx = RuntimeEnvironment.getApplication();
        ctx.getSharedPreferences("chatgpt_device_session", Context.MODE_PRIVATE)
                .edit()
                .putString("account_uid", "legacy-uid")
                .putString("iv", "bad-iv")
                .putString("ciphertext", "bad-ciphertext")
                .commit();

        ChatGptDeviceSession session = new ChatGptDeviceSession(ctx);
        assertFalse(session.isPaired());
        session.clear();
        assertTrue(ctx.getSharedPreferences("chatgpt_device_session", Context.MODE_PRIVATE).getAll().isEmpty());
    }

    @Test
    public void manualRefreshBypassesBackoffWhileBackgroundPollRespectsIt() {
        long now = 1_000_000L;
        long retryAfter = now + 120_000L;
        assertTrue(ChatGptDeviceAgent.shouldDeferPollForBackoff(false, now, retryAfter));
        assertFalse(ChatGptDeviceAgent.shouldDeferPollForBackoff(true, now, retryAfter));
        assertFalse(ChatGptDeviceAgent.shouldDeferPollForBackoff(false, retryAfter, retryAfter));
    }

    @Test
    public void errorRedactionPreservesSafeHttpStatusWithoutLeakingBody() {
        assertEquals("Connector error (HTTP 400 invalid_request)",
                ChatGptDeviceAgent.redactErrorSummary(
                        new IllegalStateException("Connector error (HTTP 400 invalid_request)")));
        assertEquals("Unauthenticated",
                ChatGptDeviceAgent.redactErrorSummary(new IllegalStateException("Unauthenticated")));
        assertEquals("IllegalStateException",
                ChatGptDeviceAgent.redactErrorSummary(
                        new IllegalStateException("Bearer secret-token-value")));
    }

    @Test
    public void defaultExitNodeCapabilitiesAreSafeReadOnlySet() {
        java.util.EnumSet<ChatGptAccessSettings.Capability> caps =
                ChatGptDeviceAgent.defaultExitNodeCapabilities();
        assertEquals(3, caps.size());
        assertTrue(caps.contains(ChatGptAccessSettings.Capability.STATUS));
        assertTrue(caps.contains(ChatGptAccessSettings.Capability.EXIT_NODES));
        assertTrue(caps.contains(ChatGptAccessSettings.Capability.DIAGNOSTICS));
        assertFalse(caps.contains(ChatGptAccessSettings.Capability.FIREWALL));
        assertFalse(caps.contains(ChatGptAccessSettings.Capability.VPN));
        assertFalse(caps.contains(ChatGptAccessSettings.Capability.SCANS));
    }

    @Test
    public void sessionResetChoicesFollowsAccountIdentity() {
        assertFalse(ChatGptDeviceSession.shouldResetChoicesForAccount("uid-a", "uid-a", false));
        assertTrue(ChatGptDeviceSession.shouldResetChoicesForAccount("uid-a", "uid-a", true));
        assertTrue(ChatGptDeviceSession.shouldResetChoicesForAccount("uid-a", "uid-b", false));
        assertTrue(ChatGptDeviceSession.shouldResetChoicesForAccount("", "uid-a", false));
        assertTrue(ChatGptDeviceSession.shouldResetChoicesForAccount(null, "uid-a", false));
    }

    @Test
    public void legacyPollFallbackUsesNarrowValidSubsetAndRetriesFullSchemaPeriodically() {
        assertEquals(16, ChatGptDeviceAgent.LEGACY_POLL_ACTIONS.size());
        assertEquals(35, ChatGptDeviceAgent.selectPollActions(false).size());
        assertEquals(16, ChatGptDeviceAgent.selectPollActions(true).size());
        assertTrue(ChatGptDeviceAgent.selectPollActions(false)
                .containsAll(ChatGptDeviceAgent.LEGACY_POLL_ACTIONS));

        assertTrue(ChatGptDeviceAgent.isPollSchemaRejection(
                new IllegalStateException("Connector error (HTTP 400 invalid_request)")));
        assertFalse(ChatGptDeviceAgent.isPollSchemaRejection(
                new IllegalStateException("Connector error (HTTP 403 access_denied)")));
        assertFalse(ChatGptDeviceAgent.isPollSchemaRejection(
                new IllegalStateException("Connector error (HTTP 500)")));

        long now = 1_000_000L;
        long retryFullAt = now + 60_000L;
        assertTrue(ChatGptDeviceAgent.shouldUseLegacyPollActions(false, true, now, retryFullAt));
        assertFalse(ChatGptDeviceAgent.shouldUseLegacyPollActions(true, true, now, retryFullAt));
        assertFalse(ChatGptDeviceAgent.shouldUseLegacyPollActions(false, true, retryFullAt, retryFullAt));
        assertFalse(ChatGptDeviceAgent.shouldUseLegacyPollActions(false, false, now, retryFullAt));
    }
}
