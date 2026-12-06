#define _POSIX_C_SOURCE 200809L
#include "dns_policy.h"
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

struct netcap_dns_policy {
    bool block_dot;
    bool block_direct_ip;

    bool has_custom_dns_v4;
    uint8_t custom_dns_v4[4];
    bool has_custom_dns_v6;
    uint8_t custom_dns_v6[16];
    uint8_t last_dns_family;

    int32_t *lan_blocked_uids;
    uint32_t lan_blocked_count;
};

netcap_dns_policy_t *netcap_dns_policy_create(void) {
    netcap_dns_policy_t *pol = calloc(1, sizeof(netcap_dns_policy_t));
    if (pol) {
        pol->has_custom_dns_v4 = true;
        pol->last_dns_family = 4;
        pol->custom_dns_v4[0] = 1;
        pol->custom_dns_v4[1] = 1;
        pol->custom_dns_v4[2] = 1;
        pol->custom_dns_v4[3] = 1;
    }
    return pol;
}

void netcap_dns_policy_destroy(netcap_dns_policy_t *pol) {
    if (!pol) return;
    free(pol->lan_blocked_uids);
    free(pol);
}

void netcap_dns_policy_set_block_dot(netcap_dns_policy_t *pol, bool block) {
    if (pol) pol->block_dot = block;
}

bool netcap_dns_policy_is_dot_blocked(const netcap_dns_policy_t *pol) {
    return pol ? pol->block_dot : false;
}

void netcap_dns_policy_set_block_direct_ip(netcap_dns_policy_t *pol, bool block) {
    if (pol) pol->block_direct_ip = block;
}

bool netcap_dns_policy_is_direct_ip_blocked(const netcap_dns_policy_t *pol) {
    return pol ? pol->block_direct_ip : false;
}

int netcap_dns_policy_set_custom_dns(netcap_dns_policy_t *pol, const char *dns_ip) {
    if (!pol) return -1;
    if (!dns_ip || dns_ip[0] == '\0') {
        pol->has_custom_dns_v4 = true;
        pol->last_dns_family = 4;
        pol->custom_dns_v4[0] = 1;
        pol->custom_dns_v4[1] = 1;
        pol->custom_dns_v4[2] = 1;
        pol->custom_dns_v4[3] = 1;
        pol->has_custom_dns_v6 = false;
        memset(pol->custom_dns_v6, 0, sizeof(pol->custom_dns_v6));
        return 0;
    }

    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, dns_ip, &a4) == 1) {
        pol->has_custom_dns_v4 = true;
        pol->last_dns_family = 4;
        memcpy(pol->custom_dns_v4, &a4.s_addr, 4);
        return 0;
    } else if (inet_pton(AF_INET6, dns_ip, &a6) == 1) {
        pol->has_custom_dns_v6 = true;
        pol->last_dns_family = 6;
        memcpy(pol->custom_dns_v6, &a6.s6_addr, 16);
        return 0;
    }
    return -1;
}

int netcap_dns_policy_set_custom_dns_v6(netcap_dns_policy_t *pol, const char *dns_ip_v6) {
    if (!pol) return -1;
    if (!dns_ip_v6 || dns_ip_v6[0] == '\0') {
        pol->has_custom_dns_v6 = false;
        memset(pol->custom_dns_v6, 0, sizeof(pol->custom_dns_v6));
        return 0;
    }
    struct in6_addr a6;
    if (inet_pton(AF_INET6, dns_ip_v6, &a6) == 1) {
        pol->has_custom_dns_v6 = true;
        memcpy(pol->custom_dns_v6, &a6.s6_addr, 16);
        return 0;
    }
    return -1;
}

bool netcap_dns_policy_get_custom_dns(const netcap_dns_policy_t *pol, uint8_t out_ip[16], uint8_t *out_family) {
    if (!pol) return false;
    if (pol->last_dns_family == 6 && pol->has_custom_dns_v6) {
        if (out_ip) memcpy(out_ip, pol->custom_dns_v6, 16);
        if (out_family) *out_family = 6;
        return true;
    }
    if (pol->has_custom_dns_v4) {
        if (out_ip) {
            memset(out_ip, 0, 16);
            memcpy(out_ip, pol->custom_dns_v4, 4);
        }
        if (out_family) *out_family = 4;
        return true;
    }
    if (pol->has_custom_dns_v6) {
        if (out_ip) memcpy(out_ip, pol->custom_dns_v6, 16);
        if (out_family) *out_family = 6;
        return true;
    }
    return false;
}

static int uid_compare(const void *a, const void *b) {
    int32_t ia = *(const int32_t *)a;
    int32_t ib = *(const int32_t *)b;
    return (ia > ib) - (ia < ib);
}

void netcap_dns_policy_set_lan_blocked_uids(netcap_dns_policy_t *pol, const int32_t *uids, uint32_t count) {
    if (!pol) return;
    free(pol->lan_blocked_uids);
    pol->lan_blocked_uids = NULL;
    pol->lan_blocked_count = 0;

    if (uids && count > 0) {
        pol->lan_blocked_uids = malloc(count * sizeof(int32_t));
        if (pol->lan_blocked_uids) {
            memcpy(pol->lan_blocked_uids, uids, count * sizeof(int32_t));
            pol->lan_blocked_count = count;
            qsort(pol->lan_blocked_uids, count, sizeof(int32_t), uid_compare);
        }
    }
}

static bool is_lan_ip(const uint8_t *dst_ip, uint8_t family) {
    if (!dst_ip) return false;
    if (family == 4) {
        if (dst_ip[0] == 10) return true;                           /* 10.0.0.0/8 */
        if (dst_ip[0] == 172 && (dst_ip[1] >= 16 && dst_ip[1] <= 31)) return true; /* 172.16.0.0/12 */
        if (dst_ip[0] == 192 && dst_ip[1] == 168) return true;      /* 192.168.0.0/16 */
        if (dst_ip[0] == 169 && dst_ip[1] == 254) return true;      /* 169.254.0.0/16 */
        if (dst_ip[0] == 127) return true;                          /* 127.0.0.0/8 */
        return false;
    } else if (family == 6) {
        /* fe80::/10 link local */
        if (dst_ip[0] == 0xFE && (dst_ip[1] & 0xC0) == 0x80) return true;
        /* fc00::/7 unique local */
        if ((dst_ip[0] & 0xFE) == 0xFC) return true;
        /* ::1 */
        static const uint8_t loopback[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        if (memcmp(dst_ip, loopback, 16) == 0) return true;
        return false;
    }
    return false;
}

static bool is_multicast_or_unspecified(const uint8_t *dst_ip, uint8_t family) {
    if (!dst_ip) return true;
    if (family == 4) {
        if ((dst_ip[0] & 0xF0) == 0xE0) return true;                /* 224.0.0.0/4 multicast */
        if (dst_ip[0] == 0 || (dst_ip[0] == 255 && dst_ip[1] == 255 && dst_ip[2] == 255 && dst_ip[3] == 255)) return true;
        return false;
    } else if (family == 6) {
        if (dst_ip[0] == 0xFF) return true;                         /* ff00::/8 multicast */
        static const uint8_t unspec[16] = {0};
        return memcmp(dst_ip, unspec, 16) == 0;
    }
    return true;
}

bool netcap_dns_policy_should_block_direct_ip(const netcap_dns_policy_t *pol, int32_t uid,
                                              const uint8_t *dst_ip, uint8_t family,
                                              uint16_t dst_port, const char *domain,
                                              bool exempt_dest) {
    if (!pol || !pol->block_direct_ip) return false;
    if (uid < 10000) return false; /* Preserve OS/kernel/system UIDs */
    if (exempt_dest) return false;
    if (domain && domain[0] != '\0') return false;
    if (dst_port == 53 || dst_port == 5353) return false;
    if (!dst_ip || is_lan_ip(dst_ip, family) || is_multicast_or_unspecified(dst_ip, family)) return false;

    if (family == 4 && pol->has_custom_dns_v4) {
        if (memcmp(dst_ip, pol->custom_dns_v4, 4) == 0) return false;
    } else if (family == 6 && pol->has_custom_dns_v6) {
        if (memcmp(dst_ip, pol->custom_dns_v6, 16) == 0) return false;
    }
    return true;
}

bool netcap_dns_policy_is_lan_blocked(const netcap_dns_policy_t *pol, int32_t uid, const uint8_t *dst_ip, uint8_t family) {
    if (!pol || uid < 0 || pol->lan_blocked_count == 0) return false;
    if (!is_lan_ip(dst_ip, family)) return false;

    /* Binary search for UID */
    const int32_t *res = bsearch(&uid, pol->lan_blocked_uids, pol->lan_blocked_count, sizeof(int32_t), uid_compare);
    return (res != NULL);
}

static uint16_t compute_checksum(const void *data, size_t len) {
    const uint16_t *p = data;
    uint32_t sum = 0;
    while (len > 1) { sum += *p++; len -= 2; }
    if (len) sum += *(const uint8_t *)p;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)~sum;
}

bool netcap_dns_policy_rewrite_dns_packet(const netcap_dns_policy_t *pol, uint8_t *pkt, uint32_t len, uint32_t ip_hdr_len, uint8_t family) {
    if (!pol || !pkt || len < ip_hdr_len + 8) return false;

    if (family == 4 && pol->has_custom_dns_v4) {
        /* Rewrite IPv4 destination IP (bytes 16..19) */
        memcpy(pkt + 16, pol->custom_dns_v4, 4);

        /* Recompute IPv4 Header Checksum */
        pkt[10] = 0;
        pkt[11] = 0;
        uint16_t csum = compute_checksum(pkt, ip_hdr_len);
        memcpy(pkt + 10, &csum, 2);

        /* Clear UDP checksum (optional in IPv4) */
        pkt[ip_hdr_len + 6] = 0;
        pkt[ip_hdr_len + 7] = 0;
        return true;
    } else if (family == 6 && pol->has_custom_dns_v6) {
        /* Rewrite IPv6 destination IP (bytes 24..39) */
        memcpy(pkt + 24, pol->custom_dns_v6, 16);
        return true;
    }
    return false;
}
