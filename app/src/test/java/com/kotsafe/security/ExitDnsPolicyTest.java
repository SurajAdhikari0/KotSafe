package com.kotsafe.security;

import android.content.SharedPreferences;
import android.os.Build;

import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import com.kotsafe.security.model.Prefs;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

@RunWith(RobolectricTestRunner.class)
@Config(application = TestKotSafe.class, sdk = {Build.VERSION_CODES.TIRAMISU})
public class ExitDnsPolicyTest {

    @Test
    public void isPublicIpv4DnsCandidate_filtersPrivateReservedAndQuad9Only() {
        assertTrue(CaptureService.isPublicIpv4DnsCandidate("1.1.1.1"));
        assertTrue(CaptureService.isPublicIpv4DnsCandidate("8.8.8.8"));
        assertTrue(CaptureService.isPublicIpv4DnsCandidate("172.71.220.70")); // Cloudflare public, NOT RFC 1918

        assertFalse(CaptureService.isPublicIpv4DnsCandidate(""));
        assertFalse(CaptureService.isPublicIpv4DnsCandidate(null));
        assertFalse(CaptureService.isPublicIpv4DnsCandidate("9.9.9.9"));
        assertFalse(CaptureService.isPublicIpv4DnsCandidate("10.215.173.2"));
        assertFalse(CaptureService.isPublicIpv4DnsCandidate("127.0.0.1"));
        assertFalse(CaptureService.isPublicIpv4DnsCandidate("100.64.0.1"));
        assertFalse(CaptureService.isPublicIpv4DnsCandidate("169.254.1.1"));
        assertFalse(CaptureService.isPublicIpv4DnsCandidate("172.16.0.1"));
        assertFalse(CaptureService.isPublicIpv4DnsCandidate("172.31.255.254"));
        assertFalse(CaptureService.isPublicIpv4DnsCandidate("192.168.1.1"));
        assertFalse(CaptureService.isPublicIpv4DnsCandidate("224.0.0.1"));
        assertFalse(CaptureService.isPublicIpv4DnsCandidate("2001:4860:4860::8888"));
        assertFalse(CaptureService.isPublicIpv4DnsCandidate("dns.google"));
    }

    @Test
    public void resolveExitSafeDnsV4_fallsBackToCloudflareWhenUnsetOrPrivate() {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(
                ApplicationProvider.getApplicationContext());
        prefs.edit().clear().commit();

        assertEquals("1.1.1.1", CaptureService.resolveExitSafeDnsV4(prefs));

        prefs.edit().putString(Prefs.PREF_DNS_SERVER_V4, "192.168.1.1").commit();
        assertEquals("1.1.1.1", CaptureService.resolveExitSafeDnsV4(prefs));

        prefs.edit().putString(Prefs.PREF_DNS_SERVER_V4, "8.8.4.4").commit();
        assertEquals("8.8.4.4", CaptureService.resolveExitSafeDnsV4(prefs));
    }
}
