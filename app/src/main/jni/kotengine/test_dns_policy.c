#include "dns_policy.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>

int main(void) {
    netcap_dns_policy_t *pol = netcap_dns_policy_create();
    assert(pol != NULL);

    /* 1. Test Block DoT */
    assert(!netcap_dns_policy_is_dot_blocked(pol));
    netcap_dns_policy_set_block_dot(pol, true);
    assert(netcap_dns_policy_is_dot_blocked(pol));
    printf("Block DoT test: OK\n");

    /* 2. Test Custom DNS (defaults to 1.1.1.1 on create) */
    uint8_t dns_ip[16];
    uint8_t family = 0;
    assert(netcap_dns_policy_get_custom_dns(pol, dns_ip, &family));
    assert(family == 4);
    assert(dns_ip[0] == 1 && dns_ip[1] == 1 && dns_ip[2] == 1 && dns_ip[3] == 1);

    assert(netcap_dns_policy_set_custom_dns(pol, "8.8.8.8") == 0);
    assert(netcap_dns_policy_get_custom_dns(pol, dns_ip, &family));
    assert(family == 4);
    assert(dns_ip[0] == 8 && dns_ip[1] == 8 && dns_ip[2] == 8 && dns_ip[3] == 8);
    printf("Custom DNS test: OK (8.8.8.8)\n");

    /* 3. Test LAN blocked UIDs */
    int32_t blocked_uids[] = {10042, 10088, 10123};
    netcap_dns_policy_set_lan_blocked_uids(pol, blocked_uids, 3);

    uint8_t lan_ip[4] = {192, 168, 1, 50};
    uint8_t wan_ip[4] = {93, 184, 216, 34};

    /* UID 10088 on LAN IP -> blocked */
    assert(netcap_dns_policy_is_lan_blocked(pol, 10088, lan_ip, 4));
    /* UID 10088 on WAN IP -> NOT blocked */
    assert(!netcap_dns_policy_is_lan_blocked(pol, 10088, wan_ip, 4));
    /* UID 10001 (not in blocked list) on LAN IP -> NOT blocked */
    assert(!netcap_dns_policy_is_lan_blocked(pol, 10001, lan_ip, 4));
    printf("LAN Blocked UID test: OK\n");

    /* 4. Test Direct-IP (No-DNS) Blocking */
    assert(!netcap_dns_policy_is_direct_ip_blocked(pol));
    assert(!netcap_dns_policy_should_block_direct_ip(pol, 10050, wan_ip, 4, 443, "", false));

    netcap_dns_policy_set_block_direct_ip(pol, true);
    assert(netcap_dns_policy_is_direct_ip_blocked(pol));

    /* Raw public IP with empty domain and non-exempt user UID -> BLOCKED */
    assert(netcap_dns_policy_should_block_direct_ip(pol, 10050, wan_ip, 4, 443, "", false));
    assert(netcap_dns_policy_should_block_direct_ip(pol, 10050, wan_ip, 4, 443, NULL, false));

    /* Prior DNS resolution / SNI present -> ALLOWED */
    assert(!netcap_dns_policy_should_block_direct_ip(pol, 10050, wan_ip, 4, 443, "example.com", false));
    /* Custom DNS server IP (8.8.8.8) -> ALLOWED */
    uint8_t custom_dns_v4[4] = {8, 8, 8, 8};
    assert(!netcap_dns_policy_should_block_direct_ip(pol, 10050, custom_dns_v4, 4, 443, "", false));
    /* LAN IP, DNS port 53, system UID (<10000), SOCKS5 exempt -> ALLOWED */
    assert(!netcap_dns_policy_should_block_direct_ip(pol, 10050, lan_ip, 4, 443, "", false));
    assert(!netcap_dns_policy_should_block_direct_ip(pol, 10050, wan_ip, 4, 53, "", false));
    assert(!netcap_dns_policy_should_block_direct_ip(pol, 1000, wan_ip, 4, 443, "", false));
    assert(!netcap_dns_policy_should_block_direct_ip(pol, 10050, wan_ip, 4, 443, "", true));
    printf("Direct-IP (No DNS) blocking test: OK\n");

    /* 5. Test independent IPv4 + IPv6 custom DNS storage & rewrite for roaming dual-stack */
    assert(netcap_dns_policy_set_custom_dns_v6(pol, "2001:4860:4860::8888") == 0);
    /* Setting v6 DNS must NOT clobber v4 DNS (8.8.8.8) */
    uint8_t dns_v4_pkt[28] = {0};
    dns_v4_pkt[0] = 0x45;
    dns_v4_pkt[16] = 10; dns_v4_pkt[17] = 215; dns_v4_pkt[18] = 173; dns_v4_pkt[19] = 2;
    assert(netcap_dns_policy_rewrite_dns_packet(pol, dns_v4_pkt, sizeof(dns_v4_pkt), 20, 4));
    assert(dns_v4_pkt[16] == 8 && dns_v4_pkt[17] == 8 && dns_v4_pkt[18] == 8 && dns_v4_pkt[19] == 8);

    uint8_t dns_v6_pkt[48] = {0};
    dns_v6_pkt[0] = 0x60;
    assert(netcap_dns_policy_rewrite_dns_packet(pol, dns_v6_pkt, sizeof(dns_v6_pkt), 40, 6));
    assert(dns_v6_pkt[24] == 0x20 && dns_v6_pkt[25] == 0x01 && dns_v6_pkt[39] == 0x88);

    uint8_t v6_dns_bytes[16] = {0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0,0, 0,0, 0,0, 0,0, 0x88, 0x88};
    assert(!netcap_dns_policy_should_block_direct_ip(pol, 10050, v6_dns_bytes, 6, 443, "", false));
    printf("Dual-stack IPv4+IPv6 roaming DNS test: OK\n");

    netcap_dns_policy_destroy(pol);
    printf("ALL DNS POLICY TESTS PASSED!\n");
    return 0;
}
