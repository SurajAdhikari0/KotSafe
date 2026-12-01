package com.kotsafe.security.model;

import org.junit.Test;
import static org.junit.Assert.*;

public class InfrastructureHostMatchTest {
    @Test public void acceptsOnlyExactHostOrItsHttpUrl() {
        assertTrue(SecurityBlocklistManager.matchesInfrastructureHost("relay.example.com", "relay.example.com"));
        assertTrue(SecurityBlocklistManager.matchesInfrastructureHost("https://RELAY.example.com:443/path", "relay.example.com"));
        for (String value : new String[]{"relay.example.com.evil.test", "evil-relay.example.com",
                "https://evil.test/relay.example.com", "https://relay.example.com@evil.test",
                "https://user@relay.example.com", "ftp://relay.example.com", "https://[broken", "", null}) {
            assertFalse(String.valueOf(value), SecurityBlocklistManager.matchesInfrastructureHost(value, "relay.example.com"));
        }
    }
}
