package com.kotsafe.security.p2p;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

@RunWith(RobolectricTestRunner.class)
public class SameAccountExitNodeClientTest {
    @Test
    public void normalizeCountryCodeNeverGuessesOrHardcodes() {
        assertEquals("", SameAccountExitNodeClient.normalizeCountryCode(null));
        assertEquals("", SameAccountExitNodeClient.normalizeCountryCode(""));
        assertEquals("", SameAccountExitNodeClient.normalizeCountryCode("India"));
        assertEquals("", SameAccountExitNodeClient.normalizeCountryCode("12"));
        assertEquals("IN", SameAccountExitNodeClient.normalizeCountryCode("in"));
        assertEquals("NP", SameAccountExitNodeClient.normalizeCountryCode(" np "));
    }

    @Test
    public void buildRegisterPayloadOmitsBundleWhenOptedOut() throws Exception {
        JSONObject body = SameAccountExitNodeClient.buildRegisterPayload(
                "android_host_01",
                "Exit Phone",
                "",
                "https://relay.kotsafe.com/",
                false,
                "kotsafe-gateway://pair?room=r1&secret=s1");
        assertEquals("android_host_01", body.getString("device_uid"));
        assertEquals("", body.getString("country_code"));
        assertEquals("https://relay.kotsafe.com", body.getString("control_url"));
        assertFalse(body.getBoolean("allow_same_account"));
        assertFalse(body.has("pairing_bundle"));
    }

    @Test
    public void buildRegisterPayloadIncludesValidBundleWhenOptedIn() throws Exception {
        String bundle = "kotsafe-gateway://pair?room=r1&secret=s1&control=https://relay.kotsafe.com";
        JSONObject body = SameAccountExitNodeClient.buildRegisterPayload(
                "android_host_02",
                "Exit Phone",
                "np",
                "https://relay.kotsafe.com",
                true,
                bundle);
        assertTrue(body.getBoolean("allow_same_account"));
        assertEquals("NP", body.getString("country_code"));
        assertEquals(bundle, body.getString("pairing_bundle"));
    }

    @Test(expected = IllegalArgumentException.class)
    public void buildRegisterPayloadRejectsInvalidBundleWhenOptedIn() throws Exception {
        SameAccountExitNodeClient.buildRegisterPayload(
                "android_host_02",
                "Exit Phone",
                "",
                "https://relay.kotsafe.com",
                true,
                "https://evil.example/pair?room=r1&secret=s1");
    }
}
