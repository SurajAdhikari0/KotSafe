package com.kotsafe.security.ai;

import android.content.Context;
import androidx.test.core.app.ApplicationProvider;

import com.kotsafe.security.TestKotSafe;

import org.json.JSONObject;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(application = TestKotSafe.class)
public class ChatGptSocBridgeTest {
    private Context context;

    @Before
    public void setUp() {
        context = ApplicationProvider.getApplicationContext();
    }

    @Test
    public void classifyIndicatorHandlesHashIpAndDomain() {
        assertEquals("HASH", ChatGptSocBridge.classifyIndicator("a".repeat(64)));
        assertEquals("IP", ChatGptSocBridge.classifyIndicator("203.0.113.5"));
        assertEquals("DOMAIN", ChatGptSocBridge.classifyIndicator("c2.example.com"));
    }

    @Test
    public void socTelemetryProjectionsReturnBoundedJson() throws Exception {
        JSONObject posture = ChatGptSocBridge.getSocPosture(context);
        assertTrue(posture.has("overall_score"));
        assertTrue(posture.has("stalkerware_threat_count"));
        assertTrue(posture.has("high_risk_apps"));

        JSONObject report = ChatGptSocBridge.getSecurityReport(context);
        assertTrue(report.has("report_available"));
        assertTrue(report.has("recent_reports"));
        assertTrue(report.has("security_findings"));

        JSONObject incidents = ChatGptSocBridge.getNetworkIncidents(context);
        assertTrue(incidents.has("recent_alerts"));
        assertTrue(incidents.has("threat_flows"));
        assertTrue(incidents.has("recent_blocked_flows"));
    }

    @Test
    public void containThreatProtectsKotSafeAndPrivateDns() throws Exception {
        JSONObject selfApp = ChatGptSocBridge.containThreat(context, context.getPackageName(), "app", "test");
        assertFalse(selfApp.getBoolean("contained"));

        JSONObject dnsIp = ChatGptSocBridge.containThreat(context, "8.8.8.8", "ip", "test");
        assertFalse(dnsIp.getBoolean("contained"));

        ChatGptAccessSettings settings = new ChatGptAccessSettings(context);
        assertTrue(ChatGptDeviceAgent.requiresLocalApproval("contain_threat", settings));
        settings.setAutoApproveWritesEnabled(true);
        assertFalse(ChatGptDeviceAgent.requiresLocalApproval("contain_threat", settings));
    }
}
