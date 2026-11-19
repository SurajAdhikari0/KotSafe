package com.kotsafe.security.p2p;

import org.junit.Test;
import static org.junit.Assert.*;

public class P2PProfileAndDiscoveryTest {

    @Test
    public void testProfileNameValidation_validNames() {
        assertTrue(GatewayProfileManager.isValidProfileName("Home Exit"));
        assertTrue(GatewayProfileManager.isValidProfileName("Samsung S25"));
        assertTrue(GatewayProfileManager.isValidProfileName("Office-Gateway_01.a"));
        assertTrue(GatewayProfileManager.isValidProfileName("Node 1"));
        assertTrue(GatewayProfileManager.isValidProfileName("12345678901234567890")); // Exactly 20 chars
    }

    @Test
    public void testProfileNameValidation_invalidNames() {
        // Exceeds 20 characters
        assertFalse(GatewayProfileManager.isValidProfileName("123456789012345678901")); // 21 chars
        assertFalse(GatewayProfileManager.isValidProfileName("Very Long Profile Name That Exceeds Limit"));

        // Empty or whitespace
        assertFalse(GatewayProfileManager.isValidProfileName(null));
        assertFalse(GatewayProfileManager.isValidProfileName(""));
        assertFalse(GatewayProfileManager.isValidProfileName("   "));

        // Injection characters and symbols
        assertFalse(GatewayProfileManager.isValidProfileName("<script>"));
        assertFalse(GatewayProfileManager.isValidProfileName("Node' OR 1=1--"));
        assertFalse(GatewayProfileManager.isValidProfileName("Node; rm -rf /"));
        assertFalse(GatewayProfileManager.isValidProfileName("Node\"Test"));
        assertFalse(GatewayProfileManager.isValidProfileName("Node$Eval"));
        assertFalse(GatewayProfileManager.isValidProfileName("Node#Tag"));
    }

    @Test
    public void testPrivateOrLocalIpDetection() {
        // Local / Private subnets (Wi-Fi, hotspot, loopback, link-local)
        assertTrue(DirectPunchCoordinator.isPrivateOrLocalIp("127.0.0.1"));
        assertTrue(DirectPunchCoordinator.isPrivateOrLocalIp("localhost"));
        assertTrue(DirectPunchCoordinator.isPrivateOrLocalIp("::1"));
        assertTrue(DirectPunchCoordinator.isPrivateOrLocalIp("192.168.1.1"));
        assertTrue(DirectPunchCoordinator.isPrivateOrLocalIp("192.168.43.1")); // Android Hotspot default
        assertTrue(DirectPunchCoordinator.isPrivateOrLocalIp("10.0.0.5"));
        assertTrue(DirectPunchCoordinator.isPrivateOrLocalIp("172.16.0.1"));
        assertTrue(DirectPunchCoordinator.isPrivateOrLocalIp("172.31.255.255"));
        assertTrue(DirectPunchCoordinator.isPrivateOrLocalIp("169.254.10.20"));

        // Public / WAN IPs
        assertFalse(DirectPunchCoordinator.isPrivateOrLocalIp("117.99.135.98"));
        assertFalse(DirectPunchCoordinator.isPrivateOrLocalIp("8.8.8.8"));
        assertFalse(DirectPunchCoordinator.isPrivateOrLocalIp("1.1.1.1"));
        assertFalse(DirectPunchCoordinator.isPrivateOrLocalIp("172.32.0.1")); // Above 172.31
        assertFalse(DirectPunchCoordinator.isPrivateOrLocalIp("172.15.0.1")); // Below 172.16
        assertFalse(DirectPunchCoordinator.isPrivateOrLocalIp(null));
        assertFalse(DirectPunchCoordinator.isPrivateOrLocalIp(""));
    }
}

