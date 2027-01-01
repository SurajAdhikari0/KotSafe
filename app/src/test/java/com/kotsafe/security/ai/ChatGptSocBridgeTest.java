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
        assertTrue(ChatGptDeviceAgent.requiresLocalApproval("contain_threat", settings));
    }

    @Test public void mcpUsesTheSamePriorityAsDeviceReview() throws Exception {
        com.kotsafe.security.model.AlertRecord alert = new com.kotsafe.security.model.AlertRecord(
                "projection", 123, com.kotsafe.security.model.AlertRecord.Severity.HIGH,
                com.kotsafe.security.model.AlertRecord.AlertType.MALWARE,
                "⚠️ JA4 TLS STACK DRIFT",
                "Anomalous TLS/QUIC stack shift (t13d1516h2_8daaf6152771_e5627efa2ab1) contacting example.org Target: example.org. Pending user confirmation.",
                "com.linkedin.android");
        assertEquals("HIGH",ChatGptSocBridge.projectAlert(context,alert).getString("severity"));
        java.lang.reflect.Field store = com.kotsafe.security.model.AlertStore.class.getDeclaredField("sInstance");
        store.setAccessible(true);
        Object previous = store.get(null);
        try {
            store.set(null,null);
            context.getSharedPreferences("kotsafe_alerts",0).edit().putString("alerts_json",
                    new org.json.JSONArray().put(alert.toJson()).toString()).commit();
            assertEquals(1,com.kotsafe.security.model.SocReview.reassess(context));
            JSONObject projected = ChatGptSocBridge.projectAlert(context,alert);
            assertEquals("HIGH",projected.getString("original_severity"));
            assertEquals("LOW",projected.getString("severity"));
            assertEquals(0,ChatGptSocBridge.getSocPosture(context).getInt("unresolved_high"));
        } finally {
            store.set(null,previous);
        }
    }
}
