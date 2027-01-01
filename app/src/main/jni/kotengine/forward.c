#define _POSIX_C_SOURCE 200809L
#include "forward.h"
#include "capture_engine.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#ifdef __ANDROID__
#include <android/log.h>
#define LOG_TAG "KotFwd"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#else
#include <stdio.h>
#define LOG_TAG "KotFwd"
#define LOGI(...) do { printf("[INFO] %s: ", LOG_TAG); printf(__VA_ARGS__); printf("\n"); } while(0)
#define LOGW(...) do { printf("[WARN] %s: ", LOG_TAG); printf(__VA_ARGS__); printf("\n"); } while(0)
#define LOGE(...) do { printf("[ERROR] %s: ", LOG_TAG); printf(__VA_ARGS__); printf("\n"); } while(0)
#endif

#define NETCAP_NIL_FWD UINT32_MAX
#define MAX_UDP_REPLY 65535
#define MAX_TCP_REPLY 8192
#define MAX_TCP_POLL_FDS 512
#define MAX_TCP_RECV_BURST 64

#define TCP_FLAG_FIN 0x01
#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_RST 0x04
#define TCP_FLAG_PSH 0x08
#define TCP_FLAG_ACK 0x10
#define TCP_FLAG_URG 0x20

/* --- UDP Flow State --- */
typedef struct {
    netcap_flow_key_t key;
    uint8_t reply_src_ip[16];
    int sock;
    time_t last_seen;
    uint8_t occupied;
    uint32_t hash_next;
} udp_flow_t;

/* --- TCP Flow State --- */
typedef enum {
    TCP_FLOW_CLOSED = 0,
    TCP_FLOW_CONNECTING,
    TCP_FLOW_SOCKS_CONNECTING,
    TCP_FLOW_SOCKS_GREETING_ACK,
    TCP_FLOW_SOCKS_CONNECT_ACK,
    TCP_FLOW_ESTABLISHED,
    TCP_FLOW_FIN_WAIT,
    TCP_FLOW_SERVER_FIN
} tcp_flow_state_t;

typedef struct {
    netcap_flow_key_t key;
    uint8_t socks_dst_ip[16];
    uint8_t socks_dst_family;
    int sock;
    tcp_flow_state_t state;
    time_t last_seen;
    uint32_t client_seq;      /* Current client seq tracked */
    uint32_t server_seq;      /* Synthetic server seq tracked */
    uint8_t socks_buf[32];    /* Buffer for incremental SOCKS5 handshake accumulation */
    uint8_t socks_buf_len;    /* Number of accumulated bytes in socks_buf */
    uint8_t occupied;
    uint32_t hash_next;
} tcp_flow_t;

/* --- ICMPv4 Echo Flow State ---
 * Relayed through unprivileged ping sockets (SOCK_DGRAM/IPPROTO_ICMP), which
 * Android permits for regular apps. The kernel rewrites the echo identifier
 * to the socket's local id, so we remember the client's original id and
 * restore it on the reply path. */
#define MAX_ICMP_FLOWS 64
#define MAX_ICMP_REPLY 2048

#define MAX_DNS_SOCKS_FLOWS 64
#define MAX_DNS_QUERY 2048
#define MAX_DNS_REPLY 4096
#define DNS_SOCKS_TIMEOUT_SECS 10
#define MAX_DNS_RESP_CACHE 128
#define MAX_DNS_KEY_LEN 264
#define DNS_RESP_CACHE_MAX_TTL 120

typedef struct {
    uint8_t key[MAX_DNS_KEY_LEN];
    uint16_t key_len;
    uint8_t reply[MAX_DNS_REPLY];
    uint16_t reply_len;
    time_t expires_at;
    time_t last_used;
    uint8_t occupied;
} dns_resp_cache_entry_t;

typedef enum {
    DNS_SOCKS_CONNECTING = 0,
    DNS_SOCKS_GREETING_ACK,
    DNS_SOCKS_CONNECT_ACK,
    DNS_SOCKS_SENDING,
    DNS_SOCKS_READING
} dns_socks_state_t;

typedef struct {
    netcap_flow_key_t key;
    uint8_t reply_src_ip[16];
    uint8_t target_ip[16];
    uint8_t target_family;
    int sock;
    dns_socks_state_t state;
    time_t last_seen;
    uint16_t txid;
    uint8_t socks_buf[264];
    uint16_t socks_buf_len;
    uint8_t tx_buf[2 + MAX_DNS_QUERY];
    uint32_t tx_len;
    uint32_t tx_sent;
    uint8_t rx_buf[2 + MAX_DNS_REPLY];
    uint32_t rx_len;
    uint32_t rx_expected;
    uint8_t occupied;
} dns_socks_flow_t;

typedef struct {
    uint8_t src_ip[4];
    uint8_t dst_ip[4];
    uint16_t echo_id;         /* client's original identifier (network order) */
    int sock;
    time_t last_seen;
    uint8_t occupied;
} icmp_flow_t;

struct netcap_forward_engine {
    int tun_fd;

    /* UDP flows */
    udp_flow_t *udp_flows;
    uint32_t udp_capacity;
    uint32_t *udp_buckets;
    uint32_t udp_bucket_mask;
    uint32_t udp_free_head;
    uint32_t udp_count;

    /* TCP flows */
    tcp_flow_t *tcp_flows;
    uint32_t tcp_capacity;
    uint32_t *tcp_buckets;
    uint32_t tcp_bucket_mask;
    uint32_t tcp_free_head;
    uint32_t tcp_count;

    netcap_protect_fd_cb protect_cb;
    void *protect_user_data;

    netcap_tcp_backend_t tcp_backend; /* optional external backend */

    icmp_flow_t icmp_flows[MAX_ICMP_FLOWS];
    dns_socks_flow_t dns_socks_flows[MAX_DNS_SOCKS_FLOWS];
    dns_resp_cache_entry_t dns_resp_cache[MAX_DNS_RESP_CACHE];

    /* SOCKS5 proxy configuration */
    uint8_t socks5_ip[16];
    uint8_t socks5_family; /* 4 or 6, or 0 if disabled */
    uint16_t socks5_port;  /* 0 if disabled */

    /* Public upstream DNS target for port 53 traffic tunneled over SOCKS5 */
    uint8_t dns_target_ip[16];
    uint8_t dns_target_family;

    void *engine; /* netcap_engine_t pointer for stats/conn tracking */
};

static uint32_t fwd_hash(const netcap_flow_key_t *k) {
    uint32_t h = 2166136261u;
    const uint8_t *p = (const uint8_t *)k;
    for (size_t i = 0; i < sizeof(*k); i++) { h ^= p[i]; h *= 16777619u; }
    return h;
}

static uint32_t next_pow2(uint32_t n) { uint32_t p = 1; while (p < n) p <<= 1; return p; }

static uint32_t csum_add(uint32_t sum, const uint8_t *data, uint32_t len);
static uint16_t csum_fold(uint32_t sum);

static uint16_t ip_checksum(const void *data, size_t len) {
    return csum_fold(csum_add(0, data, (uint32_t)len));
}

static uint16_t tcp_checksum_v4(const uint8_t src_ip[4], const uint8_t dst_ip[4],
                                const uint8_t *tcp_seg, uint16_t tcp_len) {
    // Packed flow keys need not be uint16_t-aligned. Sum bytes, never cast them.
    uint32_t sum = csum_add(0, src_ip, 4);
    sum = csum_add(sum, dst_ip, 4);
    sum += IPPROTO_TCP;
    sum += tcp_len;
    return csum_fold(csum_add(sum, tcp_seg, tcp_len));
}

netcap_forward_engine_t *netcap_forward_create(int tun_fd) {
    netcap_forward_engine_t *f = calloc(1, sizeof(*f));
    if (!f) return NULL;
    f->tun_fd = tun_fd;

    /* Setup UDP table */
    f->udp_capacity = 512;
    f->udp_flows = calloc(f->udp_capacity, sizeof(udp_flow_t));
    uint32_t udp_nbuckets = next_pow2(f->udp_capacity + f->udp_capacity / 3 + 1);
    f->udp_bucket_mask = udp_nbuckets - 1;
    f->udp_buckets = malloc(udp_nbuckets * sizeof(uint32_t));
    if (!f->udp_flows || !f->udp_buckets) {
        netcap_forward_destroy(f);
        return NULL;
    }
    for (uint32_t i = 0; i < udp_nbuckets; i++) f->udp_buckets[i] = NETCAP_NIL_FWD;
    for (uint32_t i = 0; i < f->udp_capacity; i++) f->udp_flows[i].hash_next = (i + 1 < f->udp_capacity) ? i + 1 : NETCAP_NIL_FWD;
    f->udp_free_head = 0;

    /* Setup TCP table */
    f->tcp_capacity = 512;
    f->tcp_flows = calloc(f->tcp_capacity, sizeof(tcp_flow_t));
    uint32_t tcp_nbuckets = next_pow2(f->tcp_capacity + f->tcp_capacity / 3 + 1);
    f->tcp_bucket_mask = tcp_nbuckets - 1;
    f->tcp_buckets = malloc(tcp_nbuckets * sizeof(uint32_t));
    if (!f->tcp_flows || !f->tcp_buckets) {
        netcap_forward_destroy(f);
        return NULL;
    }
    for (uint32_t i = 0; i < tcp_nbuckets; i++) f->tcp_buckets[i] = NETCAP_NIL_FWD;
    for (uint32_t i = 0; i < f->tcp_capacity; i++) f->tcp_flows[i].hash_next = (i + 1 < f->tcp_capacity) ? i + 1 : NETCAP_NIL_FWD;
    f->tcp_free_head = 0;

    for (uint32_t i = 0; i < MAX_ICMP_FLOWS; i++) f->icmp_flows[i].sock = -1;
    for (uint32_t i = 0; i < MAX_DNS_SOCKS_FLOWS; i++) f->dns_socks_flows[i].sock = -1;

    f->dns_target_family = 4;
    f->dns_target_ip[0] = 1;
    f->dns_target_ip[1] = 1;
    f->dns_target_ip[2] = 1;
    f->dns_target_ip[3] = 1;

    return f;
}

static void close_udp_flow_slot(netcap_forward_engine_t *f, uint32_t idx) {
    udp_flow_t *s = &f->udp_flows[idx];
    if (s->sock >= 0) close(s->sock);
    uint32_t bucket = fwd_hash(&s->key) & f->udp_bucket_mask;
    uint32_t cur = f->udp_buckets[bucket], prev = NETCAP_NIL_FWD;
    while (cur != NETCAP_NIL_FWD) {
        if (cur == idx) {
            if (prev == NETCAP_NIL_FWD) f->udp_buckets[bucket] = f->udp_flows[cur].hash_next;
            else f->udp_flows[prev].hash_next = f->udp_flows[cur].hash_next;
            break;
        }
        prev = cur; cur = f->udp_flows[cur].hash_next;
    }
    memset(s, 0, sizeof(*s));
    s->hash_next = f->udp_free_head;
    f->udp_free_head = idx;
    f->udp_count--;
}

static void close_tcp_flow_slot(netcap_forward_engine_t *f, uint32_t idx) {
    tcp_flow_t *s = &f->tcp_flows[idx];
    if (s->sock >= 0) close(s->sock);
    uint32_t bucket = fwd_hash(&s->key) & f->tcp_bucket_mask;
    uint32_t cur = f->tcp_buckets[bucket], prev = NETCAP_NIL_FWD;
    while (cur != NETCAP_NIL_FWD) {
        if (cur == idx) {
            if (prev == NETCAP_NIL_FWD) f->tcp_buckets[bucket] = f->tcp_flows[cur].hash_next;
            else f->tcp_flows[prev].hash_next = f->tcp_flows[cur].hash_next;
            break;
        }
        prev = cur; cur = f->tcp_flows[cur].hash_next;
    }
    memset(s, 0, sizeof(*s));
    s->hash_next = f->tcp_free_head;
    f->tcp_free_head = idx;
    f->tcp_count--;
}

void netcap_forward_destroy(netcap_forward_engine_t *f) {
    if (!f) return;
    if (f->udp_flows) {
        for (uint32_t i = 0; i < f->udp_capacity; i++) {
            if (f->udp_flows[i].occupied && f->udp_flows[i].sock >= 0) close(f->udp_flows[i].sock);
        }
        free(f->udp_flows);
    }
    free(f->udp_buckets);

    if (f->tcp_flows) {
        for (uint32_t i = 0; i < f->tcp_capacity; i++) {
            if (f->tcp_flows[i].occupied && f->tcp_flows[i].sock >= 0) close(f->tcp_flows[i].sock);
        }
        free(f->tcp_flows);
    }
    free(f->tcp_buckets);

    for (uint32_t i = 0; i < MAX_ICMP_FLOWS; i++) {
        if (f->icmp_flows[i].occupied && f->icmp_flows[i].sock >= 0) close(f->icmp_flows[i].sock);
    }
    for (uint32_t i = 0; i < MAX_DNS_SOCKS_FLOWS; i++) {
        if (f->dns_socks_flows[i].occupied && f->dns_socks_flows[i].sock >= 0) close(f->dns_socks_flows[i].sock);
    }

    free(f);
}

void netcap_forward_set_protect_cb(netcap_forward_engine_t *f,
                                    netcap_protect_fd_cb cb, void *user_data) {
    f->protect_cb = cb;
    f->protect_user_data = user_data;
}

void netcap_forward_set_engine(netcap_forward_engine_t *f, void *engine) {
    if (!f) return;
    f->engine = engine;
}

void netcap_forward_set_tcp_backend(netcap_forward_engine_t *f,
                                     const netcap_tcp_backend_t *backend) {
    if (backend) f->tcp_backend = *backend;
    else memset(&f->tcp_backend, 0, sizeof(f->tcp_backend));
}

static void clear_dns_resp_cache(netcap_forward_engine_t *f) {
    if (!f) return;
    memset(f->dns_resp_cache, 0, sizeof(f->dns_resp_cache));
}

static bool build_dns_cache_key(const uint8_t *msg, uint32_t len,
                                uint8_t out_key[MAX_DNS_KEY_LEN], uint16_t *out_len) {
    if (!msg || len < 17 || !out_key || !out_len) return false;
    if (((msg[2] >> 3) & 0x0F) != 0) return false; /* Standard query only */
    uint16_t qdcount = (uint16_t)(((uint16_t)msg[4] << 8) | msg[5]);
    if (qdcount != 1) return false;
    uint32_t pos = 12;
    uint32_t kpos = 0;
    while (pos < len) {
        uint8_t label_len = msg[pos++];
        if (label_len == 0) {
            if (kpos + 5 > MAX_DNS_KEY_LEN || pos + 4 > len) return false;
            out_key[kpos++] = 0;
            memcpy(out_key + kpos, msg + pos, 4); /* QTYPE + QCLASS */
            kpos += 4;
            *out_len = (uint16_t)kpos;
            return true;
        }
        if ((label_len & 0xC0) != 0 || label_len > 63) return false; /* No compression in question */
        if (pos + label_len > len || kpos + 1 + label_len > MAX_DNS_KEY_LEN) return false;
        out_key[kpos++] = label_len;
        for (uint8_t i = 0; i < label_len; i++) {
            uint8_t ch = msg[pos++];
            if (ch >= 'A' && ch <= 'Z') ch = (uint8_t)(ch + ('a' - 'A'));
            out_key[kpos++] = ch;
        }
    }
    return false;
}

static uint32_t dns_skip_name(const uint8_t *msg, uint32_t len, uint32_t pos) {
    for (uint32_t steps = 0; steps < 128 && pos < len; steps++) {
        uint8_t label = msg[pos];
        if (label == 0) return pos + 1;
        if ((label & 0xC0) == 0xC0) {
            if (pos + 2 > len) return 0;
            return pos + 2;
        }
        if ((label & 0xC0) != 0 || label > 63) return 0;
        if (pos + 1 + label > len) return 0;
        pos += 1 + label;
    }
    return 0;
}

static bool extract_dns_response_ttl(const uint8_t *msg, uint32_t len, uint32_t *out_ttl) {
    if (!msg || len < 12 || !out_ttl) return false;
    if ((msg[2] & 0x80) == 0) return false;            /* Must be response (QR=1) */
    if (((msg[2] >> 3) & 0x0F) != 0) return false;     /* Standard query */
    if ((msg[2] & 0x02) != 0) return false;            /* Not truncated (TC=0) */
    if ((msg[3] & 0x0F) != 0) return false;            /* NOERROR only */
    uint16_t qdcount = (uint16_t)(((uint16_t)msg[4] << 8) | msg[5]);
    uint16_t ancount = (uint16_t)(((uint16_t)msg[6] << 8) | msg[7]);
    if (qdcount != 1 || ancount == 0) return false;

    uint32_t pos = dns_skip_name(msg, len, 12);
    if (pos == 0 || pos + 4 > len) return false;
    pos += 4; /* QTYPE + QCLASS */

    uint32_t min_ttl = DNS_RESP_CACHE_MAX_TTL;
    for (uint16_t i = 0; i < ancount; i++) {
        pos = dns_skip_name(msg, len, pos);
        if (pos == 0 || pos + 10 > len) return false;
        uint32_t ttl = ((uint32_t)msg[pos + 4] << 24) |
                       ((uint32_t)msg[pos + 5] << 16) |
                       ((uint32_t)msg[pos + 6] << 8) |
                       (uint32_t)msg[pos + 7];
        uint16_t rdlen = (uint16_t)(((uint16_t)msg[pos + 8] << 8) | msg[pos + 9]);
        pos += 10;
        if (pos + rdlen > len) return false;
        pos += rdlen;
        if (ttl == 0) return false;
        if (ttl < min_ttl) min_ttl = ttl;
    }
    *out_ttl = min_ttl;
    return true;
}

static bool lookup_dns_resp_cache(netcap_forward_engine_t *f, const uint8_t *query, uint32_t qlen,
                                  uint8_t out_reply[MAX_DNS_REPLY], uint32_t *out_len) {
    uint8_t key[MAX_DNS_KEY_LEN];
    uint16_t key_len = 0;
    if (!build_dns_cache_key(query, qlen, key, &key_len)) return false;
    time_t now = time(NULL);
    for (uint32_t i = 0; i < MAX_DNS_RESP_CACHE; i++) {
        dns_resp_cache_entry_t *e = &f->dns_resp_cache[i];
        if (!e->occupied) continue;
        if (now >= e->expires_at) {
            e->occupied = 0;
            continue;
        }
        if (e->key_len == key_len && memcmp(e->key, key, key_len) == 0 && e->reply_len >= 12) {
            memcpy(out_reply, e->reply, e->reply_len);
            out_reply[0] = query[0];
            out_reply[1] = query[1];
            *out_len = e->reply_len;
            e->last_used = now;
            return true;
        }
    }
    return false;
}

static void store_dns_resp_cache(netcap_forward_engine_t *f, const uint8_t *resp, uint32_t rlen) {
    if (rlen < 17 || rlen > MAX_DNS_REPLY) return;
    uint32_t ttl = 0;
    if (!extract_dns_response_ttl(resp, rlen, &ttl)) return;
    uint8_t key[MAX_DNS_KEY_LEN];
    uint16_t key_len = 0;
    if (!build_dns_cache_key(resp, rlen, key, &key_len)) return;

    time_t now = time(NULL);
    dns_resp_cache_entry_t *slot = NULL;
    dns_resp_cache_entry_t *oldest = NULL;
    for (uint32_t i = 0; i < MAX_DNS_RESP_CACHE; i++) {
        dns_resp_cache_entry_t *e = &f->dns_resp_cache[i];
        if (!e->occupied) {
            if (!slot) slot = e;
            continue;
        }
        if (now >= e->expires_at) {
            e->occupied = 0;
            if (!slot) slot = e;
            continue;
        }
        if (e->key_len == key_len && memcmp(e->key, key, key_len) == 0) {
            slot = e;
            break;
        }
        if (!oldest || e->last_used < oldest->last_used) oldest = e;
    }
    if (!slot) slot = oldest;
    if (!slot) return;
    memcpy(slot->key, key, key_len);
    slot->key_len = key_len;
    memcpy(slot->reply, resp, rlen);
    slot->reply_len = (uint16_t)rlen;
    slot->expires_at = now + (time_t)ttl;
    slot->last_used = now;
    slot->occupied = 1;
}

void netcap_forward_set_socks5_proxy(netcap_forward_engine_t *f, const char *proxy_ip, uint16_t proxy_port) {
    if (!f) return;
    clear_dns_resp_cache(f);
    if (!proxy_ip || proxy_port == 0) {
        f->socks5_port = 0;
        f->socks5_family = 0;
        memset(f->socks5_ip, 0, sizeof(f->socks5_ip));
        return;
    }
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, proxy_ip, &a4) == 1) {
        f->socks5_family = 4;
        f->socks5_port = proxy_port;
        memset(f->socks5_ip, 0, sizeof(f->socks5_ip));
        memcpy(f->socks5_ip, &a4.s_addr, 4);
    } else if (inet_pton(AF_INET6, proxy_ip, &a6) == 1) {
        f->socks5_family = 6;
        f->socks5_port = proxy_port;
        memcpy(f->socks5_ip, &a6.s6_addr, 16);
    } else {
        f->socks5_port = 0;
        f->socks5_family = 0;
    }
}

static bool is_public_dns_ip(const uint8_t *ip, uint8_t family) {
    if (!ip) return false;
    if (family == 4) {
        if (ip[0] == 0) return false;                               /* 0.0.0.0/8 */
        if (ip[0] == 10) return false;                              /* 10.0.0.0/8 */
        if (ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127) return false; /* 100.64.0.0/10 CGNAT */
        if (ip[0] == 127) return false;                             /* 127.0.0.0/8 */
        if (ip[0] == 169 && ip[1] == 254) return false;             /* 169.254.0.0/16 */
        if (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) return false;  /* 172.16.0.0/12 */
        if (ip[0] == 192 && ip[1] == 168) return false;             /* 192.168.0.0/16 */
        if (ip[0] >= 224) return false;                             /* multicast/reserved */
        return true;
    } else if (family == 6) {
        static const uint8_t unspec[16] = {0};
        static const uint8_t loopback[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        if (memcmp(ip, unspec, 16) == 0) return false;
        if (memcmp(ip, loopback, 16) == 0) return false;
        if ((ip[0] & 0xFE) == 0xFC) return false;                   /* fc00::/7 */
        if (ip[0] == 0xFE && (ip[1] & 0xC0) == 0x80) return false;  /* fe80::/10 */
        if (ip[0] == 0xFF) return false;                            /* ff00::/8 */
        return true;
    }
    return false;
}

static void set_default_dns_target(netcap_forward_engine_t *f) {
    memset(f->dns_target_ip, 0, sizeof(f->dns_target_ip));
    f->dns_target_family = 4;
    f->dns_target_ip[0] = 1;
    f->dns_target_ip[1] = 1;
    f->dns_target_ip[2] = 1;
    f->dns_target_ip[3] = 1;
}

void netcap_forward_set_socks5_dns_target(netcap_forward_engine_t *f, const char *dns_ip) {
    if (!f) return;
    clear_dns_resp_cache(f);
    if (!dns_ip || dns_ip[0] == '\0') {
        set_default_dns_target(f);
        return;
    }
    struct in_addr a4;
    struct in6_addr a6;
    uint8_t buf[16] = {0};
    if (inet_pton(AF_INET, dns_ip, &a4) == 1) {
        memcpy(buf, &a4.s_addr, 4);
        if (is_public_dns_ip(buf, 4)) {
            memset(f->dns_target_ip, 0, sizeof(f->dns_target_ip));
            memcpy(f->dns_target_ip, buf, 4);
            f->dns_target_family = 4;
            return;
        }
    } else if (inet_pton(AF_INET6, dns_ip, &a6) == 1) {
        memcpy(buf, &a6.s6_addr, 16);
        if (is_public_dns_ip(buf, 6)) {
            memcpy(f->dns_target_ip, buf, 16);
            f->dns_target_family = 6;
            return;
        }
    }
    set_default_dns_target(f);
}

static void resolve_socks5_dns_target(const netcap_forward_engine_t *f, uint8_t out_ip[16], uint8_t *out_family) {
    if (is_public_dns_ip(f->dns_target_ip, f->dns_target_family)) {
        memcpy(out_ip, f->dns_target_ip, 16);
        *out_family = f->dns_target_family;
        return;
    }
    memset(out_ip, 0, 16);
    out_ip[0] = 1; out_ip[1] = 1; out_ip[2] = 1; out_ip[3] = 1;
    *out_family = 4;
}

static int socks5_send_connect(int sock, const uint8_t dst_ip[16], uint8_t family, uint16_t dst_port) {
    uint16_t dp = htons(dst_port);
    if (family == 4) {
        uint8_t req[10];
        req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x01;
        memcpy(req + 4, dst_ip, 4);
        memcpy(req + 8, &dp, 2);
        return (send(sock, req, sizeof(req), 0) == (ssize_t)sizeof(req)) ? 0 : -1;
    }
    uint8_t req[22];
    req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x04;
    memcpy(req + 4, dst_ip, 16);
    memcpy(req + 20, &dp, 2);
    return (send(sock, req, sizeof(req), 0) == (ssize_t)sizeof(req)) ? 0 : -1;
}

static uint32_t socks5_reply_expected_len(const uint8_t *buf, uint32_t len) {
    if (len < 4) return 0;
    if (buf[3] == 0x04) return 22;
    if (buf[3] == 0x03) {
        if (len < 5) return 0;
        return 4u + 1u + (uint32_t)buf[4] + 2u;
    }
    return 10;
}

static int connect_socks5_socket(netcap_forward_engine_t *f, int *out_rc) {
    int family = (f->socks5_family == 6) ? AF_INET6 : AF_INET;
    int sock = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (sock < 0) return -1;
    fcntl(sock, F_SETFL, O_NONBLOCK);
    int one = 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (f->protect_cb && f->protect_cb(sock, f->protect_user_data) != 0) {
        close(sock);
        return -1;
    }
    struct sockaddr_storage dst = {0};
    socklen_t dst_len;
    if (f->socks5_family == 6) {
        struct sockaddr_in6 *d = (struct sockaddr_in6 *)&dst;
        d->sin6_family = AF_INET6;
        d->sin6_port = htons(f->socks5_port);
        memcpy(&d->sin6_addr, f->socks5_ip, 16);
        dst_len = sizeof(*d);
    } else {
        struct sockaddr_in *d = (struct sockaddr_in *)&dst;
        d->sin_family = AF_INET;
        d->sin_port = htons(f->socks5_port);
        memcpy(&d->sin_addr, f->socks5_ip, 4);
        dst_len = sizeof(*d);
    }
    int rc = connect(sock, (struct sockaddr *)&dst, dst_len);
    if (rc != 0 && errno != EINPROGRESS) {
        close(sock);
        return -1;
    }
    *out_rc = rc;
    return sock;
}

static void write_reply_v4_udp_pkt(netcap_forward_engine_t *f, const netcap_flow_key_t *key,
                                   const uint8_t reply_src_ip[16],
                                   const uint8_t *payload, uint32_t payload_len) {
    uint8_t pkt[20 + 8 + MAX_UDP_REPLY];
    if (payload_len > MAX_UDP_REPLY) payload_len = MAX_UDP_REPLY;
    uint32_t udp_len = 8 + payload_len;
    uint32_t total_len = 20 + udp_len;

    uint8_t *ip = pkt;
    memset(ip, 0, 20);
    ip[0] = 0x45;                       /* version 4, IHL 5 */
    ip[2] = (uint8_t)(total_len >> 8);  ip[3] = (uint8_t)total_len;
    ip[6] = 0x40;                       /* don't fragment */
    ip[8] = 64;                         /* TTL */
    ip[9] = IPPROTO_UDP;                /* UDP */
    memcpy(ip + 12, reply_src_ip, 4);   /* reply src = original destination (e.g. 10.215.173.2) */
    memcpy(ip + 16, key->src_ip, 4);    /* reply dst = original client */
    uint16_t csum = ip_checksum(ip, 20);
    memcpy(ip + 10, &csum, 2);

    uint8_t *udp = pkt + 20;
    uint16_t sp = htons(key->dst_port), dp = htons(key->src_port), ul = htons((uint16_t)udp_len);
    memcpy(udp, &sp, 2); memcpy(udp + 2, &dp, 2);
    memcpy(udp + 4, &ul, 2);
    udp[6] = 0; udp[7] = 0;
    memcpy(udp + 8, payload, payload_len);

    if (f->tun_fd >= 0) { if (write(f->tun_fd, pkt, total_len) < 0) { /* ignore */ } }
    if (f->engine) netcap_engine_record_reply_data((netcap_engine_t *)f->engine, key, payload, payload_len, total_len);
}

static void write_reply_v6_udp_pkt(netcap_forward_engine_t *f, const netcap_flow_key_t *key,
                                   const uint8_t reply_src_ip[16],
                                   const uint8_t *payload, uint32_t payload_len) {
    uint8_t pkt[40 + 8 + MAX_UDP_REPLY];
    if (payload_len > MAX_UDP_REPLY) payload_len = MAX_UDP_REPLY;
    uint32_t udp_len = 8 + payload_len;
    uint32_t total_len = 40 + udp_len;

    uint8_t *ip = pkt;
    memset(ip, 0, 40);
    ip[0] = 0x60;                       /* IPv6 */
    ip[4] = (uint8_t)(udp_len >> 8); ip[5] = (uint8_t)udp_len;
    ip[6] = IPPROTO_UDP;
    ip[7] = 64;                         /* Hop limit */
    memcpy(ip + 8, reply_src_ip, 16);
    memcpy(ip + 24, key->src_ip, 16);

    uint8_t *udp = pkt + 40;
    uint16_t sp = htons(key->dst_port), dp = htons(key->src_port), ul = htons((uint16_t)udp_len);
    memcpy(udp, &sp, 2); memcpy(udp + 2, &dp, 2);
    memcpy(udp + 4, &ul, 2);
    udp[6] = 0; udp[7] = 0;
    memcpy(udp + 8, payload, payload_len);

    /* IPv6 forbids a zero UDP checksum (RFC 8200 s8.1) */
    uint8_t ph[8] = { 0, 0, (uint8_t)(udp_len >> 8), (uint8_t)udp_len, 0, 0, 0, IPPROTO_UDP };
    uint32_t sum = csum_add(0, ip + 8, 32);
    sum = csum_add(sum, ph, 8);
    sum = csum_add(sum, udp, udp_len);
    uint16_t ucsum = csum_fold(sum);
    if (ucsum == 0) ucsum = 0xFFFF;
    memcpy(udp + 6, &ucsum, 2);

    if (f->tun_fd >= 0) { if (write(f->tun_fd, pkt, total_len) < 0) { /* ignore */ } }
    if (f->engine) netcap_engine_record_reply_data((netcap_engine_t *)f->engine, key, payload, payload_len, total_len);
}

static void close_dns_socks_flow(dns_socks_flow_t *s) {
    if (s->sock >= 0) close(s->sock);
    memset(s, 0, sizeof(*s));
    s->sock = -1;
}

static int handle_dns_over_socks5(netcap_forward_engine_t *f,
                                  const netcap_flow_key_t *key,
                                  const uint8_t *payload, uint32_t payload_len,
                                  const uint8_t *reply_src_ip) {
    if (payload_len < 12 || payload_len > MAX_DNS_QUERY) return -1;

    uint8_t cached_reply[MAX_DNS_REPLY];
    uint32_t cached_len = 0;
    if (lookup_dns_resp_cache(f, payload, payload_len, cached_reply, &cached_len)) {
        const uint8_t *src = reply_src_ip ? reply_src_ip : key->dst_ip;
        if (key->family == 4) {
            write_reply_v4_udp_pkt(f, key, src, cached_reply, cached_len);
        } else if (key->family == 6) {
            write_reply_v6_udp_pkt(f, key, src, cached_reply, cached_len);
        }
        return 0;
    }

    uint16_t txid = (uint16_t)(((uint16_t)payload[0] << 8) | payload[1]);
    dns_socks_flow_t *free_slot = NULL;
    dns_socks_flow_t *oldest = NULL;

    for (uint32_t i = 0; i < MAX_DNS_SOCKS_FLOWS; i++) {
        dns_socks_flow_t *s = &f->dns_socks_flows[i];
        if (!s->occupied) {
            if (!free_slot) free_slot = s;
            continue;
        }
        if (s->txid == txid && memcmp(&s->key, key, sizeof(*key)) == 0) {
            s->last_seen = time(NULL);
            return 0; /* In-flight duplicate retransmit */
        }
        if (!oldest || s->last_seen < oldest->last_seen) oldest = s;
    }

    if (!free_slot) {
        if (!oldest) return -1;
        close_dns_socks_flow(oldest);
        free_slot = oldest;
    }

    int rc = -1;
    int sock = connect_socks5_socket(f, &rc);
    if (sock < 0) {
        LOGW("DNS-over-SOCKS5: failed to connect to proxy (dropping query, fail-closed)");
        return -1;
    }

    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->key = *key;
    if (reply_src_ip) {
        memcpy(free_slot->reply_src_ip, reply_src_ip, (key->family == 4) ? 4 : 16);
    } else {
        memcpy(free_slot->reply_src_ip, key->dst_ip, (key->family == 4) ? 4 : 16);
    }
    resolve_socks5_dns_target(f, free_slot->target_ip, &free_slot->target_family);
    free_slot->sock = sock;
    free_slot->last_seen = time(NULL);
    free_slot->txid = txid;
    free_slot->tx_buf[0] = (uint8_t)(payload_len >> 8);
    free_slot->tx_buf[1] = (uint8_t)(payload_len & 0xFF);
    memcpy(free_slot->tx_buf + 2, payload, payload_len);
    free_slot->tx_len = 2u + payload_len;
    free_slot->tx_sent = 0;
    free_slot->occupied = 1;

    if (rc == 0) {
        uint8_t greeting[3] = { 0x05, 0x01, 0x00 };
        ssize_t sn = send(sock, greeting, sizeof(greeting), 0);
        if (sn == (ssize_t)sizeof(greeting)) {
            free_slot->state = DNS_SOCKS_GREETING_ACK;
        } else if (sn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            free_slot->state = DNS_SOCKS_CONNECTING;
        } else {
            close_dns_socks_flow(free_slot);
            return -1;
        }
    } else {
        free_slot->state = DNS_SOCKS_CONNECTING;
    }
    return 0;
}

static void poll_dns_socks_replies(netcap_forward_engine_t *f) {
    struct pollfd pfds[MAX_DNS_SOCKS_FLOWS];
    uint32_t indices[MAX_DNS_SOCKS_FLOWS];
    uint32_t npoll = 0;

    for (uint32_t i = 0; i < MAX_DNS_SOCKS_FLOWS; i++) {
        dns_socks_flow_t *s = &f->dns_socks_flows[i];
        if (!s->occupied || s->sock < 0) continue;
        if (f->engine && netcap_engine_blocks_flow(f->engine, &s->key)) {
            close_dns_socks_flow(s);
            continue;
        }
        pfds[npoll].fd = s->sock;
        pfds[npoll].revents = 0;
        indices[npoll] = i;
        if (s->state == DNS_SOCKS_CONNECTING || s->state == DNS_SOCKS_SENDING) {
            pfds[npoll].events = POLLOUT | POLLERR | POLLHUP;
        } else {
            pfds[npoll].events = POLLIN | POLLERR | POLLHUP;
        }
        npoll++;
    }

    if (npoll == 0) return;
    if (poll(pfds, npoll, 0) <= 0) return;

    for (uint32_t k = 0; k < npoll; k++) {
        if (pfds[k].revents == 0) continue;
        dns_socks_flow_t *s = &f->dns_socks_flows[indices[k]];
        if (!s->occupied) continue;

        if (s->state == DNS_SOCKS_CONNECTING) {
            if (pfds[k].revents & POLLOUT) {
                int err = 0;
                socklen_t len = sizeof(err);
                getsockopt(s->sock, SOL_SOCKET, SO_ERROR, &err, &len);
                if (err == 0) {
                    uint8_t greeting[3] = { 0x05, 0x01, 0x00 };
                    if (send(s->sock, greeting, sizeof(greeting), 0) == (ssize_t)sizeof(greeting)) {
                        s->state = DNS_SOCKS_GREETING_ACK;
                        s->last_seen = time(NULL);
                    } else {
                        close_dns_socks_flow(s);
                    }
                } else {
                    close_dns_socks_flow(s);
                }
            } else if (pfds[k].revents & (POLLERR | POLLHUP)) {
                close_dns_socks_flow(s);
            }
            continue;
        }

        if (s->state == DNS_SOCKS_GREETING_ACK) {
            if (pfds[k].revents & POLLIN) {
                ssize_t n = recv(s->sock, s->socks_buf + s->socks_buf_len, 2 - s->socks_buf_len, 0);
                if (n > 0) {
                    s->socks_buf_len += (uint16_t)n;
                    if (s->socks_buf_len < 2) continue;
                    if (s->socks_buf[0] == 0x05 && s->socks_buf[1] == 0x00) {
                        s->socks_buf_len = 0;
                        if (socks5_send_connect(s->sock, s->target_ip, s->target_family, 53) == 0) {
                            s->state = DNS_SOCKS_CONNECT_ACK;
                            s->last_seen = time(NULL);
                        } else {
                            close_dns_socks_flow(s);
                        }
                    } else {
                        close_dns_socks_flow(s);
                    }
                } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                    close_dns_socks_flow(s);
                }
            } else if (pfds[k].revents & (POLLERR | POLLHUP)) {
                close_dns_socks_flow(s);
            }
            continue;
        }

        if (s->state == DNS_SOCKS_CONNECT_ACK) {
            if (pfds[k].revents & POLLIN) {
                ssize_t n = recv(s->sock, s->socks_buf + s->socks_buf_len,
                                 sizeof(s->socks_buf) - s->socks_buf_len, 0);
                if (n > 0) {
                    s->socks_buf_len += (uint16_t)n;
                    uint32_t expected = socks5_reply_expected_len(s->socks_buf, s->socks_buf_len);
                    if (expected == 0 || expected > sizeof(s->socks_buf)) {
                        if (expected > sizeof(s->socks_buf)) close_dns_socks_flow(s);
                        continue;
                    }
                    if (s->socks_buf_len < expected) continue;
                    if (s->socks_buf[0] != 0x05 || s->socks_buf[1] != 0x00) {
                        close_dns_socks_flow(s);
                        continue;
                    }
                    s->socks_buf_len = 0;
                    s->state = DNS_SOCKS_SENDING;
                    s->last_seen = time(NULL);
                    while (s->tx_sent < s->tx_len) {
                        ssize_t sn = send(s->sock, s->tx_buf + s->tx_sent, s->tx_len - s->tx_sent, 0);
                        if (sn > 0) s->tx_sent += (uint32_t)sn;
                        else if (sn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                        else { close_dns_socks_flow(s); break; }
                    }
                    if (s->occupied && s->tx_sent == s->tx_len) {
                        s->state = DNS_SOCKS_READING;
                    }
                } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                    close_dns_socks_flow(s);
                }
            } else if (pfds[k].revents & (POLLERR | POLLHUP)) {
                close_dns_socks_flow(s);
            }
            continue;
        }

        if (s->state == DNS_SOCKS_SENDING) {
            if (pfds[k].revents & POLLOUT) {
                while (s->tx_sent < s->tx_len) {
                    ssize_t sn = send(s->sock, s->tx_buf + s->tx_sent, s->tx_len - s->tx_sent, 0);
                    if (sn > 0) s->tx_sent += (uint32_t)sn;
                    else if (sn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                    else { close_dns_socks_flow(s); break; }
                }
                if (s->occupied && s->tx_sent == s->tx_len) {
                    s->state = DNS_SOCKS_READING;
                    s->last_seen = time(NULL);
                }
            } else if (pfds[k].revents & (POLLERR | POLLHUP)) {
                close_dns_socks_flow(s);
            }
            continue;
        }

        if (s->state == DNS_SOCKS_READING) {
            if (pfds[k].revents & POLLIN) {
                uint32_t want = (s->rx_expected > 0) ? (s->rx_expected - s->rx_len) : (2u - s->rx_len);
                ssize_t n = recv(s->sock, s->rx_buf + s->rx_len, want, 0);
                if (n > 0) {
                    s->rx_len += (uint32_t)n;
                    s->last_seen = time(NULL);
                    if (s->rx_expected == 0 && s->rx_len >= 2) {
                        uint32_t msg_len = ((uint32_t)s->rx_buf[0] << 8) | s->rx_buf[1];
                        if (msg_len < 12 || msg_len > MAX_DNS_REPLY) {
                            close_dns_socks_flow(s);
                            continue;
                        }
                        s->rx_expected = 2u + msg_len;
                    }
                    if (s->rx_expected > 0 && s->rx_len >= s->rx_expected) {
                        uint32_t dns_len = s->rx_expected - 2u;
                        store_dns_resp_cache(f, s->rx_buf + 2, dns_len);
                        if (s->key.family == 4) {
                            write_reply_v4_udp_pkt(f, &s->key, s->reply_src_ip, s->rx_buf + 2, dns_len);
                        } else if (s->key.family == 6) {
                            write_reply_v6_udp_pkt(f, &s->key, s->reply_src_ip, s->rx_buf + 2, dns_len);
                        }
                        close_dns_socks_flow(s);
                    }
                } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                    close_dns_socks_flow(s);
                }
            } else if (pfds[k].revents & (POLLERR | POLLHUP)) {
                close_dns_socks_flow(s);
            }
        }
    }
}

/* --- UDP Engine Functions --- */

static udp_flow_t *find_udp_flow(netcap_forward_engine_t *f, const netcap_flow_key_t *key) {
    uint32_t bucket = fwd_hash(key) & f->udp_bucket_mask;
    uint32_t cur = f->udp_buckets[bucket];
    while (cur != NETCAP_NIL_FWD) {
        if (f->udp_flows[cur].occupied && memcmp(&f->udp_flows[cur].key, key, sizeof(*key)) == 0)
            return &f->udp_flows[cur];
        cur = f->udp_flows[cur].hash_next;
    }
    return NULL;
}

static udp_flow_t *create_udp_flow(netcap_forward_engine_t *f, const netcap_flow_key_t *key, const uint8_t *reply_src_ip) {
    if (f->udp_free_head == NETCAP_NIL_FWD) {
        for (uint32_t i = 0; i < f->udp_capacity; i++) {
            if (f->udp_flows[i].occupied) { close_udp_flow_slot(f, i); break; }
        }
        if (f->udp_free_head == NETCAP_NIL_FWD) return NULL;
    }

    int family = (key->family == 4) ? AF_INET : AF_INET6;
    int sock = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        LOGE("create_udp_flow: socket() failed errno=%d", errno);
        return NULL;
    }
    fcntl(sock, F_SETFL, O_NONBLOCK);

    if (f->protect_cb && f->protect_cb(sock, f->protect_user_data) != 0) {
        LOGE("create_udp_flow: protect_cb failed for sock=%d", sock);
        close(sock);
        return NULL;
    }

    struct sockaddr_storage dst = {0};
    socklen_t dst_len;
    if (key->family == 4) {
        struct sockaddr_in *d = (struct sockaddr_in *)&dst;
        d->sin_family = AF_INET;
        d->sin_port = htons(key->dst_port);
        memcpy(&d->sin_addr, key->dst_ip, 4);
        dst_len = sizeof(*d);
    } else {
        struct sockaddr_in6 *d = (struct sockaddr_in6 *)&dst;
        d->sin6_family = AF_INET6;
        d->sin6_port = htons(key->dst_port);
        memcpy(&d->sin6_addr, key->dst_ip, 16);
        dst_len = sizeof(*d);
    }
    if (connect(sock, (struct sockaddr *)&dst, dst_len) != 0) {
        if (errno == ENETUNREACH && key->family == 4) {
            /* RFC 6052 NAT64 synthesis: 64:ff9b::/96 */
            close(sock);
            sock = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
            if (sock >= 0) {
                fcntl(sock, F_SETFL, O_NONBLOCK);
                if (!f->protect_cb || f->protect_cb(sock, f->protect_user_data) == 0) {
                    struct sockaddr_in6 d6 = {0};
                    d6.sin6_family = AF_INET6;
                    d6.sin6_port = htons(key->dst_port);
                    d6.sin6_addr.s6_addr[0] = 0x00;
                    d6.sin6_addr.s6_addr[1] = 0x64;
                    d6.sin6_addr.s6_addr[2] = 0xff;
                    d6.sin6_addr.s6_addr[3] = 0x9b;
                    memcpy(&d6.sin6_addr.s6_addr[12], key->dst_ip, 4);
                    if (connect(sock, (struct sockaddr *)&d6, sizeof(d6)) == 0) {
                        LOGI("create_udp_flow: NAT64 RFC 6052 fallback succeeded for dst_port=%d", key->dst_port);
                        goto udp_connected;
                    }
                }
                close(sock);
            }
        }
        LOGE("create_udp_flow: connect failed errno=%d (%s)", errno, strerror(errno));
        close(sock);
        return NULL;
    }
udp_connected:;
    uint32_t idx = f->udp_free_head;
    f->udp_free_head = f->udp_flows[idx].hash_next;
    udp_flow_t *s = &f->udp_flows[idx];
    memset(s, 0, sizeof(*s));
    s->key = *key;
    if (reply_src_ip) {
        memcpy(s->reply_src_ip, reply_src_ip, (key->family == 4) ? 4 : 16);
    } else {
        memcpy(s->reply_src_ip, key->dst_ip, (key->family == 4) ? 4 : 16);
    }
    s->sock = sock;
    s->last_seen = time(NULL);
    s->occupied = 1;

    uint32_t bucket = fwd_hash(key) & f->udp_bucket_mask;
    s->hash_next = f->udp_buckets[bucket];
    f->udp_buckets[bucket] = idx;
    f->udp_count++;
    return s;
}

int netcap_forward_handle_udp(netcap_forward_engine_t *f,
                               const netcap_flow_key_t *key,
                               const uint8_t *full_packet, uint32_t packet_len,
                               uint32_t ip_hdr_len, uint32_t udp_hdr_len,
                               const uint8_t *reply_src_ip) {
    if (packet_len < ip_hdr_len + udp_hdr_len) return -1;
    const uint8_t *payload = full_packet + ip_hdr_len + udp_hdr_len;
    uint32_t payload_len = packet_len - ip_hdr_len - udp_hdr_len;

    if (f->socks5_port > 0) {
        if (key->dst_port == 53) {
            return handle_dns_over_socks5(f, key, payload, payload_len, reply_src_ip);
        }
        return -1; /* Fail closed: never bypass SOCKS5 with direct UDP */
    }

    udp_flow_t *flow = find_udp_flow(f, key);
    if (!flow) flow = create_udp_flow(f, key, reply_src_ip);
    if (!flow) return -1;

    flow->last_seen = time(NULL);
    ssize_t sent = send(flow->sock, payload, payload_len, 0);
    return (sent >= 0) ? 0 : -1;
}

static void write_reply_v4_udp(netcap_forward_engine_t *f, const udp_flow_t *s,
                               const uint8_t *payload, uint32_t payload_len) {
    write_reply_v4_udp_pkt(f, &s->key, s->reply_src_ip, payload, payload_len);
}

static void write_reply_v6_udp(netcap_forward_engine_t *f, const udp_flow_t *s,
                               const uint8_t *payload, uint32_t payload_len) {
    write_reply_v6_udp_pkt(f, &s->key, s->reply_src_ip, payload, payload_len);
}

/* --- ICMPv4 Echo Engine Functions --- */

static void close_icmp_flow(icmp_flow_t *s) {
    if (s->sock >= 0) close(s->sock);
    memset(s, 0, sizeof(*s));
    s->sock = -1;
}

static icmp_flow_t *get_icmp_flow(netcap_forward_engine_t *f, const uint8_t src[4],
                                  const uint8_t dst[4], uint16_t echo_id) {
    icmp_flow_t *free_slot = NULL, *oldest = NULL;
    for (uint32_t i = 0; i < MAX_ICMP_FLOWS; i++) {
        icmp_flow_t *s = &f->icmp_flows[i];
        if (!s->occupied) { if (!free_slot) free_slot = s; continue; }
        if (s->echo_id == echo_id && memcmp(s->src_ip, src, 4) == 0 && memcmp(s->dst_ip, dst, 4) == 0)
            return s;
        if (!oldest || s->last_seen < oldest->last_seen) oldest = s;
    }
    if (!free_slot) { close_icmp_flow(oldest); free_slot = oldest; }

    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (sock < 0) return NULL;
    fcntl(sock, F_SETFL, O_NONBLOCK);
    if (f->protect_cb && f->protect_cb(sock, f->protect_user_data) != 0) {
        close(sock);
        return NULL;
    }
    struct sockaddr_in d = {0};
    d.sin_family = AF_INET;
    memcpy(&d.sin_addr, dst, 4);
    if (connect(sock, (struct sockaddr *)&d, sizeof(d)) != 0) {
        close(sock);
        return NULL;
    }

    memcpy(free_slot->src_ip, src, 4);
    memcpy(free_slot->dst_ip, dst, 4);
    free_slot->echo_id = echo_id;
    free_slot->sock = sock;
    free_slot->last_seen = time(NULL);
    free_slot->occupied = 1;
    return free_slot;
}

int netcap_forward_handle_icmp(netcap_forward_engine_t *f,
                                const netcap_flow_key_t *key,
                                const uint8_t *full_packet, uint32_t packet_len,
                                uint32_t ip_hdr_len) {
    if (key->family != 4 || packet_len < ip_hdr_len + 8) return -1;
    const uint8_t *icmp = full_packet + ip_hdr_len;
    uint32_t icmp_len = packet_len - ip_hdr_len;
    if (icmp[0] != 8 /* echo request */) return -1;

    uint16_t echo_id;
    memcpy(&echo_id, icmp + 4, 2);
    icmp_flow_t *s = get_icmp_flow(f, key->src_ip, key->dst_ip, echo_id);
    if (!s) return -1;
    s->last_seen = time(NULL);

    /* Kernel fills in identifier and checksum for ping sockets */
    ssize_t sent = send(s->sock, icmp, icmp_len, 0);
    return (sent >= 0) ? 0 : -1;
}

static void write_reply_v4_icmp(netcap_forward_engine_t *f, const icmp_flow_t *s,
                                uint8_t *icmp, uint32_t icmp_len) {
    uint8_t pkt[20 + MAX_ICMP_REPLY];
    if (icmp_len > MAX_ICMP_REPLY || icmp_len < 8) return;

    /* Restore client's identifier and recompute ICMP checksum */
    memcpy(icmp + 4, &s->echo_id, 2);
    icmp[2] = 0; icmp[3] = 0;
    uint16_t icsum = ip_checksum(icmp, icmp_len);
    memcpy(icmp + 2, &icsum, 2);

    uint32_t total_len = 20 + icmp_len;
    uint8_t *ip = pkt;
    memset(ip, 0, 20);
    ip[0] = 0x45;
    ip[2] = (uint8_t)(total_len >> 8); ip[3] = (uint8_t)total_len;
    ip[8] = 64;
    ip[9] = IPPROTO_ICMP;
    memcpy(ip + 12, s->dst_ip, 4);
    memcpy(ip + 16, s->src_ip, 4);
    uint16_t csum = ip_checksum(ip, 20);
    memcpy(ip + 10, &csum, 2);
    memcpy(pkt + 20, icmp, icmp_len);

    if (f->tun_fd >= 0) write(f->tun_fd, pkt, total_len);
    if (f->engine) {
        netcap_flow_key_t key = {0};
        key.family = 4;
        key.proto = 1; /* ICMP */
        memcpy(key.src_ip, s->src_ip, 4);
        memcpy(key.dst_ip, s->dst_ip, 4);
        netcap_engine_record_reply((netcap_engine_t *)f->engine, &key, total_len);
    }
}

/* --- TCP Engine Functions --- */

static tcp_flow_t *find_tcp_flow(netcap_forward_engine_t *f, const netcap_flow_key_t *key) {
    uint32_t bucket = fwd_hash(key) & f->tcp_bucket_mask;
    uint32_t cur = f->tcp_buckets[bucket];
    while (cur != NETCAP_NIL_FWD) {
        if (f->tcp_flows[cur].occupied && memcmp(&f->tcp_flows[cur].key, key, sizeof(*key)) == 0)
            return &f->tcp_flows[cur];
        cur = f->tcp_flows[cur].hash_next;
    }
    return NULL;
}

static void write_tcp_v4(netcap_forward_engine_t *f, const netcap_flow_key_t *key,
                         uint8_t flags, uint32_t seq, uint32_t ack,
                         const uint8_t *payload, uint32_t payload_len) {
    uint8_t pkt[20 + 24 + MAX_TCP_REPLY];
    if (payload_len > MAX_TCP_REPLY) payload_len = MAX_TCP_REPLY;
    uint32_t tcp_hdr_len = (flags & TCP_FLAG_SYN) ? 24 : 20;
    uint32_t tcp_len = tcp_hdr_len + payload_len;
    uint32_t total_len = 20 + tcp_len;

    /* IPv4 header */
    uint8_t *ip = pkt;
    memset(ip, 0, 20);
    ip[0] = 0x45;
    ip[2] = (uint8_t)(total_len >> 8); ip[3] = (uint8_t)total_len;
    ip[6] = 0x40;                       /* DF */
    ip[8] = 64;                         /* TTL */
    ip[9] = IPPROTO_TCP;                /* TCP */
    memcpy(ip + 12, key->dst_ip, 4);    /* src = remote server */
    memcpy(ip + 16, key->src_ip, 4);    /* dst = client app */
    uint16_t ipcsum = ip_checksum(ip, 20);
    memcpy(ip + 10, &ipcsum, 2);

    /* TCP header */
    uint8_t *tcp = pkt + 20;
    memset(tcp, 0, tcp_hdr_len);
    uint16_t sp = htons(key->dst_port);
    uint16_t dp = htons(key->src_port);
    memcpy(tcp, &sp, 2);
    memcpy(tcp + 2, &dp, 2);

    uint32_t n_seq = htonl(seq);
    uint32_t n_ack = htonl(ack);
    memcpy(tcp + 4, &n_seq, 4);
    memcpy(tcp + 8, &n_ack, 4);
    tcp[12] = (uint8_t)((tcp_hdr_len / 4) << 4); /* data offset */
    tcp[13] = flags;
    uint16_t win = htons(65535);
    memcpy(tcp + 14, &win, 2);

    if (flags & TCP_FLAG_SYN) {
        /* MSS Option: Kind 2, Len 4, Value 1400 (0x0578) */
        tcp[20] = 0x02;
        tcp[21] = 0x04;
        tcp[22] = (uint8_t)(1400 >> 8);
        tcp[23] = (uint8_t)(1400 & 0xFF);
    }

    if (payload && payload_len > 0) {
        memcpy(pkt + 20 + tcp_hdr_len, payload, payload_len);
    }

    uint16_t tcpcsum = tcp_checksum_v4(key->dst_ip, key->src_ip, tcp, (uint16_t)tcp_len);
    memcpy(tcp + 16, &tcpcsum, 2);

    if (f->tun_fd >= 0) write(f->tun_fd, pkt, total_len);
    if (f->engine) netcap_engine_record_reply((netcap_engine_t *)f->engine, key, total_len);
}

static uint32_t csum_add(uint32_t sum, const uint8_t *data, uint32_t len) {
    while (len > 1) { sum += ((uint32_t)data[0] << 8) | data[1]; data += 2; len -= 2; }
    if (len) sum += (uint32_t)data[0] << 8;
    return sum;
}

static uint16_t csum_fold(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return htons((uint16_t)~sum);
}

static void write_tcp_v6(netcap_forward_engine_t *f, const netcap_flow_key_t *key,
                         uint8_t flags, uint32_t seq, uint32_t ack,
                         const uint8_t *payload, uint32_t payload_len) {
    uint8_t pkt[40 + 24 + MAX_TCP_REPLY];
    if (payload_len > MAX_TCP_REPLY) payload_len = MAX_TCP_REPLY;
    uint32_t tcp_hdr_len = (flags & TCP_FLAG_SYN) ? 24 : 20;
    uint32_t tcp_len = tcp_hdr_len + payload_len;
    uint32_t total_len = 40 + tcp_len;

    /* IPv6 header */
    uint8_t *ip = pkt;
    memset(ip, 0, 40);
    ip[0] = 0x60;
    ip[4] = (uint8_t)(tcp_len >> 8); ip[5] = (uint8_t)tcp_len;
    ip[6] = IPPROTO_TCP;
    ip[7] = 64;                         /* hop limit */
    memcpy(ip + 8, key->dst_ip, 16);    /* src = remote server */
    memcpy(ip + 24, key->src_ip, 16);   /* dst = client app */

    /* TCP header */
    uint8_t *tcp = pkt + 40;
    memset(tcp, 0, tcp_hdr_len);
    uint16_t sp = htons(key->dst_port), dp = htons(key->src_port);
    memcpy(tcp, &sp, 2);
    memcpy(tcp + 2, &dp, 2);
    uint32_t n_seq = htonl(seq), n_ack = htonl(ack);
    memcpy(tcp + 4, &n_seq, 4);
    memcpy(tcp + 8, &n_ack, 4);
    tcp[12] = (uint8_t)((tcp_hdr_len / 4) << 4);
    tcp[13] = flags;
    uint16_t win = htons(65535);
    memcpy(tcp + 14, &win, 2);
    if (flags & TCP_FLAG_SYN) {
        tcp[20] = 0x02; tcp[21] = 0x04;
        tcp[22] = (uint8_t)(1400 >> 8); tcp[23] = (uint8_t)(1400 & 0xFF);
    }
    if (payload && payload_len > 0) memcpy(tcp + tcp_hdr_len, payload, payload_len);

    /* Pseudo-header: src, dst, upper-layer length (32-bit), next header (32-bit) */
    uint8_t ph[8] = { 0, 0, (uint8_t)(tcp_len >> 8), (uint8_t)tcp_len, 0, 0, 0, IPPROTO_TCP };
    uint32_t sum = csum_add(0, ip + 8, 32);
    sum = csum_add(sum, ph, 8);
    sum = csum_add(sum, tcp, tcp_len);
    uint16_t tcpcsum = csum_fold(sum);
    memcpy(tcp + 16, &tcpcsum, 2);

    if (f->tun_fd >= 0) write(f->tun_fd, pkt, total_len);
    if (f->engine) netcap_engine_record_reply((netcap_engine_t *)f->engine, key, total_len);
}

static void write_tcp(netcap_forward_engine_t *f, const netcap_flow_key_t *key,
                      uint8_t flags, uint32_t seq, uint32_t ack,
                      const uint8_t *payload, uint32_t payload_len) {
    if (key->family == 6) write_tcp_v6(f, key, flags, seq, ack, payload, payload_len);
    else write_tcp_v4(f, key, flags, seq, ack, payload, payload_len);
}

static tcp_flow_t *create_tcp_flow(netcap_forward_engine_t *f, const netcap_flow_key_t *key, uint32_t client_isn) {
    if (f->tcp_free_head == NETCAP_NIL_FWD) {
        for (uint32_t i = 0; i < f->tcp_capacity; i++) {
            if (f->tcp_flows[i].occupied) { close_tcp_flow_slot(f, i); break; }
        }
        if (f->tcp_free_head == NETCAP_NIL_FWD) return NULL;
    }

    int is_dest_loopback = (key->family == 4 && key->dst_ip[0] == 127);
    int use_socks5 = (f->socks5_port > 0) && !is_dest_loopback;
    int family = use_socks5 ? ((f->socks5_family == 6) ? AF_INET6 : AF_INET)
                            : ((key->family == 4) ? AF_INET : AF_INET6);
    int sock = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (sock < 0) {
        LOGE("create_tcp_flow: socket() failed family=%d errno=%d (%s)", family, errno, strerror(errno));
        return NULL;
    }

    fcntl(sock, F_SETFL, O_NONBLOCK);
    int one = 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    if (f->protect_cb && f->protect_cb(sock, f->protect_user_data) != 0) {
        LOGE("create_tcp_flow: protect_cb failed for sock=%d", sock);
        close(sock);
        return NULL;
    }

    struct sockaddr_storage dst = {0};
    socklen_t dst_len;
    if (use_socks5) {
        if (f->socks5_family == 6) {
            struct sockaddr_in6 *d = (struct sockaddr_in6 *)&dst;
            d->sin6_family = AF_INET6;
            d->sin6_port = htons(f->socks5_port);
            memcpy(&d->sin6_addr, f->socks5_ip, 16);
            dst_len = sizeof(*d);
        } else {
            struct sockaddr_in *d = (struct sockaddr_in *)&dst;
            d->sin_family = AF_INET;
            d->sin_port = htons(f->socks5_port);
            memcpy(&d->sin_addr, f->socks5_ip, 4);
            dst_len = sizeof(*d);
        }
    } else {
        if (key->family == 4) {
            struct sockaddr_in *d = (struct sockaddr_in *)&dst;
            d->sin_family = AF_INET;
            d->sin_port = htons(key->dst_port);
            memcpy(&d->sin_addr, key->dst_ip, 4);
            dst_len = sizeof(*d);
        } else {
            struct sockaddr_in6 *d = (struct sockaddr_in6 *)&dst;
            d->sin6_family = AF_INET6;
            d->sin6_port = htons(key->dst_port);
            memcpy(&d->sin6_addr, key->dst_ip, 16);
            dst_len = sizeof(*d);
        }
    }

    int rc = connect(sock, (struct sockaddr *)&dst, dst_len);
    if (rc != 0 && errno == ENETUNREACH && key->family == 4 && !use_socks5) {
        /* RFC 6052 NAT64 synthesis: 64:ff9b::/96 */
        close(sock);
        sock = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        if (sock >= 0) {
            fcntl(sock, F_SETFL, O_NONBLOCK);
            setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            if (!f->protect_cb || f->protect_cb(sock, f->protect_user_data) == 0) {
                struct sockaddr_in6 d6 = {0};
                d6.sin6_family = AF_INET6;
                d6.sin6_port = htons(key->dst_port);
                d6.sin6_addr.s6_addr[0] = 0x00;
                d6.sin6_addr.s6_addr[1] = 0x64;
                d6.sin6_addr.s6_addr[2] = 0xff;
                d6.sin6_addr.s6_addr[3] = 0x9b;
                memcpy(&d6.sin6_addr.s6_addr[12], key->dst_ip, 4);

                rc = connect(sock, (struct sockaddr *)&d6, sizeof(d6));
                if (rc == 0 || errno == EINPROGRESS) {
                    LOGI("create_tcp_flow: NAT64 RFC 6052 fallback succeeded for dst_port=%d", key->dst_port);
                } else {
                    LOGE("create_tcp_flow: NAT64 connect failed dst_port=%d errno=%d (%s)", key->dst_port, errno, strerror(errno));
                    close(sock);
                    return NULL;
                }
            } else {
                close(sock);
                return NULL;
            }
        } else {
            return NULL;
        }
    } else if (rc != 0 && errno != EINPROGRESS) {
        LOGE("create_tcp_flow: connect failed dst_port=%d rc=%d errno=%d (%s)", key->dst_port, rc, errno, strerror(errno));
        close(sock);
        return NULL;
    }

    uint32_t idx = f->tcp_free_head;
    f->tcp_free_head = f->tcp_flows[idx].hash_next;
    tcp_flow_t *s = &f->tcp_flows[idx];
    memset(s, 0, sizeof(*s));
    s->key = *key;
    if (use_socks5 && key->dst_port == 53) {
        resolve_socks5_dns_target(f, s->socks_dst_ip, &s->socks_dst_family);
    } else {
        memcpy(s->socks_dst_ip, key->dst_ip, 16);
        s->socks_dst_family = key->family;
    }
    s->sock = sock;
    s->last_seen = time(NULL);
    s->client_seq = client_isn + 1;
    s->server_seq = 1000000000u + (uint32_t)rand();
    s->occupied = 1;

    if (use_socks5) {
        if (rc == 0) {
            uint8_t greeting[3] = { 0x05, 0x01, 0x00 };
            ssize_t sn = send(sock, greeting, 3, 0);
            s->state = (sn == 3) ? TCP_FLOW_SOCKS_GREETING_ACK : TCP_FLOW_SOCKS_CONNECTING;
        } else {
            s->state = TCP_FLOW_SOCKS_CONNECTING;
        }
    } else {
        s->state = (rc == 0) ? TCP_FLOW_ESTABLISHED : TCP_FLOW_CONNECTING;
    }

    uint32_t bucket = fwd_hash(key) & f->tcp_bucket_mask;
    s->hash_next = f->tcp_buckets[bucket];
    f->tcp_buckets[bucket] = idx;
    f->tcp_count++;

    if (!use_socks5 && s->state == TCP_FLOW_ESTABLISHED) {
        /* Immediate connect: reply SYN-ACK */
        write_tcp(f, key, TCP_FLAG_SYN | TCP_FLAG_ACK, s->server_seq, s->client_seq, NULL, 0);
        s->server_seq += 1;
    }

    return s;
}

int netcap_forward_handle_tcp(netcap_forward_engine_t *f,
                               const netcap_flow_key_t *key,
                               const uint8_t *full_packet, uint32_t packet_len,
                               uint32_t ip_hdr_len, uint32_t tcp_hdr_len,
                               uint8_t tcp_flags, uint32_t seq, uint32_t ack) {
    (void)ack;
    tcp_flow_t *flow = find_tcp_flow(f, key);

    /* 1. Client SYN */
    if (tcp_flags & TCP_FLAG_SYN) {
        if (!flow) {
            flow = create_tcp_flow(f, key, seq);
            LOGI("SYN handled: port=%d flow=%p", key->dst_port, flow);
            return flow ? 0 : -1;
        }
        return 0;
    }

    if (!flow) {
        /* Out-of-order or unknown flow: reply with RST */
        if (!(tcp_flags & TCP_FLAG_RST)) {
            LOGW("No flow found for dst_port %d, src_port %d! Sending RST (flags=0x%02x seq=%u)", key->dst_port, key->src_port, tcp_flags, seq);
            write_tcp(f, key, TCP_FLAG_RST | TCP_FLAG_ACK, 0, seq + 1, NULL, 0);
        }
        return -1;
    }

    flow->last_seen = time(NULL);

    /* 2. Client RST */
    if (tcp_flags & TCP_FLAG_RST) {
        uint32_t bucket = fwd_hash(key) & f->tcp_bucket_mask;
        uint32_t cur = f->tcp_buckets[bucket];
        while (cur != NETCAP_NIL_FWD) {
            if (&f->tcp_flows[cur] == flow) {
                close_tcp_flow_slot(f, cur);
                break;
            }
            cur = f->tcp_flows[cur].hash_next;
        }
        return 0;
    }

    /* 3. Client FIN */
    if (tcp_flags & TCP_FLAG_FIN) {
        flow->client_seq = seq + 1;
        if (flow->sock >= 0) {
            shutdown(flow->sock, SHUT_WR);
        }
        write_tcp(f, key, TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
        if (flow->state == TCP_FLOW_SERVER_FIN) {
            uint32_t bucket = fwd_hash(key) & f->tcp_bucket_mask;
            uint32_t cur = f->tcp_buckets[bucket];
            while (cur != NETCAP_NIL_FWD) {
                if (&f->tcp_flows[cur] == flow) {
                    close_tcp_flow_slot(f, cur);
                    break;
                }
                cur = f->tcp_flows[cur].hash_next;
            }
        } else {
            flow->state = TCP_FLOW_FIN_WAIT;
        }
        return 0;
    }

    /* 4. Client Payload / Data */
    if (packet_len > ip_hdr_len + tcp_hdr_len) {
        const uint8_t *payload = full_packet + ip_hdr_len + tcp_hdr_len;
        uint32_t payload_len = packet_len - ip_hdr_len - tcp_hdr_len;

        if (flow->state == TCP_FLOW_ESTABLISHED) {
            int32_t diff = (int32_t)(seq - flow->client_seq);
            if (diff <= 0) {
                /* Packet starts at or before expected client_seq */
                int32_t end_diff = (int32_t)((seq + payload_len) - flow->client_seq);
                if (end_diff <= 0) {
                    /* Retransmission guard: all bytes in this packet were already sent to socket.
                     * Re-ACK expected sequence to quench client retransmissions. */
                    write_tcp(f, key, TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                    return 0;
                }
                /* Partial overlap: skip already forwarded bytes */
                uint32_t skip = flow->client_seq - seq;
                payload += skip;
                payload_len -= skip;
            }

            size_t total_sent = 0;
            while (total_sent < payload_len) {
                ssize_t sent = send(flow->sock, payload + total_sent, payload_len - total_sent, 0);
                if (sent > 0) {
                    total_sent += (size_t)sent;
                } else if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    break;
                } else {
                    break;
                }
            }
            if (total_sent > 0) {
                flow->client_seq += (uint32_t)total_sent;
                /* Send ACK back to client */
                write_tcp(f, key, TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
            }
        }
    }

    return 0;
}

uint32_t netcap_forward_collect_pollfds(netcap_forward_engine_t *f,
                                        struct pollfd *pfds,
                                        uint32_t max_pfds) {
    if (!f || !pfds || max_pfds == 0) return 0;
    uint32_t n = 0;
    for (uint32_t i = 0; i < f->udp_capacity && n < max_pfds; i++) {
        if (f->udp_flows[i].occupied && f->udp_flows[i].sock >= 0) {
            pfds[n].fd = f->udp_flows[i].sock;
            pfds[n].events = POLLIN | POLLERR | POLLHUP;
            pfds[n].revents = 0;
            n++;
        }
    }
    for (uint32_t i = 0; i < MAX_ICMP_FLOWS && n < max_pfds; i++) {
        if (f->icmp_flows[i].occupied && f->icmp_flows[i].sock >= 0) {
            pfds[n].fd = f->icmp_flows[i].sock;
            pfds[n].events = POLLIN | POLLERR | POLLHUP;
            pfds[n].revents = 0;
            n++;
        }
    }
    for (uint32_t i = 0; i < MAX_DNS_SOCKS_FLOWS && n < max_pfds; i++) {
        dns_socks_flow_t *s = &f->dns_socks_flows[i];
        if (!s->occupied || s->sock < 0) continue;
        pfds[n].fd = s->sock;
        pfds[n].events = (s->state == DNS_SOCKS_CONNECTING || s->state == DNS_SOCKS_SENDING)
            ? (POLLOUT | POLLERR | POLLHUP)
            : (POLLIN | POLLERR | POLLHUP);
        pfds[n].revents = 0;
        n++;
    }
    for (uint32_t i = 0; i < f->tcp_capacity && n < max_pfds; i++) {
        tcp_flow_t *s = &f->tcp_flows[i];
        if (!s->occupied || s->sock < 0) continue;
        pfds[n].fd = s->sock;
        pfds[n].events = (s->state == TCP_FLOW_CONNECTING || s->state == TCP_FLOW_SOCKS_CONNECTING)
            ? (POLLOUT | POLLERR | POLLHUP)
            : (POLLIN | POLLERR | POLLHUP);
        pfds[n].revents = 0;
        n++;
    }
    return n;
}

void netcap_forward_poll_replies(netcap_forward_engine_t *f) {
    /* 1. Poll UDP replies */
    uint8_t udp_buf[MAX_UDP_REPLY];
    for (uint32_t i = 0; i < f->udp_capacity; i++) {
        if (!f->udp_flows[i].occupied) continue;
        udp_flow_t *s = &f->udp_flows[i];
        if (f->engine && netcap_engine_blocks_flow(f->engine, &s->key)) {
            close_udp_flow_slot(f, i);
            continue;
        }
        for (;;) {
            ssize_t n = recv(s->sock, udp_buf, sizeof(udp_buf), 0);
            if (n <= 0) break;
            s->last_seen = time(NULL);
            if (s->key.family == 4) write_reply_v4_udp(f, s, udp_buf, (uint32_t)n);
            else if (s->key.family == 6) write_reply_v6_udp(f, s, udp_buf, (uint32_t)n);
        }
    }

    /* 1b. Poll ICMP echo replies */
    uint8_t icmp_buf[MAX_ICMP_REPLY];
    for (uint32_t i = 0; i < MAX_ICMP_FLOWS; i++) {
        icmp_flow_t *s = &f->icmp_flows[i];
        if (!s->occupied) continue;
        netcap_flow_key_t key = {0};
        key.family = 4;
        key.proto = 1;
        memcpy(key.src_ip, s->src_ip, 4);
        memcpy(key.dst_ip, s->dst_ip, 4);
        if (f->engine && netcap_engine_blocks_flow(f->engine, &key)) {
            close_icmp_flow(s);
            continue;
        }
        for (;;) {
            ssize_t n = recv(s->sock, icmp_buf, sizeof(icmp_buf), 0);
            if (n <= 0) break;
            s->last_seen = time(NULL);
            if (icmp_buf[0] == 0 /* echo reply */) write_reply_v4_icmp(f, s, icmp_buf, (uint32_t)n);
        }
    }

    /* 1c. Poll DNS-over-SOCKS5-TCP replies */
    poll_dns_socks_replies(f);

    /* 2. Poll TCP sockets */
    struct pollfd pfds[MAX_TCP_POLL_FDS];
    uint32_t flow_indices[MAX_TCP_POLL_FDS];
    uint32_t npoll = 0;

    for (uint32_t i = 0; i < f->tcp_capacity && npoll < MAX_TCP_POLL_FDS; i++) {
        if (!f->tcp_flows[i].occupied) continue;
        tcp_flow_t *s = &f->tcp_flows[i];
        if (s->sock < 0) continue;
        if (f->engine && netcap_engine_blocks_flow(f->engine, &s->key)) {
            close_tcp_flow_slot(f, i);
            continue;
        }
        pfds[npoll].fd = s->sock;
        pfds[npoll].revents = 0;
        flow_indices[npoll] = i;

        if (s->state == TCP_FLOW_CONNECTING || s->state == TCP_FLOW_SOCKS_CONNECTING) {
            pfds[npoll].events = POLLOUT | POLLERR | POLLHUP;
        } else if (s->state == TCP_FLOW_SOCKS_GREETING_ACK || s->state == TCP_FLOW_SOCKS_CONNECT_ACK) {
            pfds[npoll].events = POLLIN | POLLERR | POLLHUP;
        } else if (s->state == TCP_FLOW_ESTABLISHED) {
            pfds[npoll].events = POLLIN | POLLERR | POLLHUP;
        } else {
            pfds[npoll].events = POLLIN;
        }
        npoll++;
    }

    if (npoll == 0) return;

    int rc = poll(pfds, npoll, 0);
    if (rc <= 0) return;

    uint8_t tcp_buf[MAX_TCP_REPLY];

    for (uint32_t k = 0; k < npoll; k++) {
        if (pfds[k].revents == 0) continue;
        uint32_t idx = flow_indices[k];
        if (!f->tcp_flows[idx].occupied) continue;
        tcp_flow_t *flow = &f->tcp_flows[idx];

        /* SOCKS5 connecting socket */
        if (flow->state == TCP_FLOW_SOCKS_CONNECTING) {
            if (pfds[k].revents & POLLOUT) {
                int err = 0;
                socklen_t len = sizeof(err);
                getsockopt(flow->sock, SOL_SOCKET, SO_ERROR, &err, &len);
                if (err == 0) {
                    uint8_t greeting[3] = { 0x05, 0x01, 0x00 };
                    ssize_t sn = send(flow->sock, greeting, 3, 0);
                    if (sn == 3) {
                        flow->state = TCP_FLOW_SOCKS_GREETING_ACK;
                        flow->last_seen = time(NULL);
                    } else {
                        LOGW("SOCKS_CONNECTING send greeting failed: sn=%zd errno=%d", sn, errno);
                        write_tcp(f, &flow->key, TCP_FLAG_RST | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                        close_tcp_flow_slot(f, idx);
                    }
                } else {
                    LOGW("SOCKS_CONNECTING getsockopt SO_ERROR=%d", err);
                    write_tcp(f, &flow->key, TCP_FLAG_RST | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                    close_tcp_flow_slot(f, idx);
                }
            } else if (pfds[k].revents & (POLLERR | POLLHUP)) {
                LOGW("SOCKS_CONNECTING poll revents=0x%x", pfds[k].revents);
                write_tcp(f, &flow->key, TCP_FLAG_RST | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                close_tcp_flow_slot(f, idx);
            }
            continue;
        }

        /* SOCKS5 waiting for greeting response */
        if (flow->state == TCP_FLOW_SOCKS_GREETING_ACK) {
            if (pfds[k].revents & POLLIN) {
                ssize_t n = recv(flow->sock, flow->socks_buf + flow->socks_buf_len,
                                 2 - flow->socks_buf_len, 0);
                if (n > 0) {
                    flow->socks_buf_len += (uint8_t)n;
                    if (flow->socks_buf_len < 2) {
                        continue; /* Wait for remaining greeting byte */
                    }
                    if (flow->socks_buf[0] == 0x05 && flow->socks_buf[1] == 0x00) {
                        flow->socks_buf_len = 0;
                        if (socks5_send_connect(flow->sock, flow->socks_dst_ip, flow->socks_dst_family, flow->key.dst_port) == 0) {
                            flow->state = TCP_FLOW_SOCKS_CONNECT_ACK;
                            flow->last_seen = time(NULL);
                        } else {
                            write_tcp(f, &flow->key, TCP_FLAG_RST | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                            close_tcp_flow_slot(f, idx);
                        }
                    } else {
                        LOGW("SOCKS_GREETING_ACK invalid: resp=[0x%02x, 0x%02x]", flow->socks_buf[0], flow->socks_buf[1]);
                        write_tcp(f, &flow->key, TCP_FLAG_RST | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                        close_tcp_flow_slot(f, idx);
                    }
                } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                    LOGW("SOCKS_GREETING_ACK EOF or error: n=%zd errno=%d", n, errno);
                    write_tcp(f, &flow->key, TCP_FLAG_RST | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                    close_tcp_flow_slot(f, idx);
                }
            } else if (pfds[k].revents & (POLLERR | POLLHUP)) {
                LOGW("SOCKS_GREETING_ACK poll revents=0x%x", pfds[k].revents);
                write_tcp(f, &flow->key, TCP_FLAG_RST | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                close_tcp_flow_slot(f, idx);
            }
            continue;
        }

        /* SOCKS5 waiting for connect response */
        if (flow->state == TCP_FLOW_SOCKS_CONNECT_ACK) {
            if (pfds[k].revents & POLLIN) {
                ssize_t n = recv(flow->sock, flow->socks_buf + flow->socks_buf_len,
                                 sizeof(flow->socks_buf) - flow->socks_buf_len, 0);
                if (n > 0) {
                    flow->socks_buf_len += (uint8_t)n;
                    uint32_t expected_len = socks5_reply_expected_len(flow->socks_buf, flow->socks_buf_len);
                    if (expected_len == 0) {
                        continue; /* Wait for ATYP / full domain length */
                    }
                    if (flow->socks_buf_len < expected_len) {
                        continue; /* Wait for full BND.ADDR + BND.PORT */
                    }
                    if (flow->socks_buf[0] == 0x05 && flow->socks_buf[1] == 0x00) {
                        flow->state = TCP_FLOW_ESTABLISHED;
                        flow->last_seen = time(NULL);
                        LOGI("SOCKS_CONNECT_ACK success -> sending SYN-ACK for port %d", flow->key.dst_port);
                        write_tcp(f, &flow->key, TCP_FLAG_SYN | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                        flow->server_seq += 1;

                        uint32_t extra = flow->socks_buf_len - expected_len;
                        if (extra > 0) {
                            write_tcp(f, &flow->key, TCP_FLAG_ACK | TCP_FLAG_PSH, flow->server_seq, flow->client_seq,
                                      flow->socks_buf + expected_len, extra);
                            flow->server_seq += extra;
                        }
                        flow->socks_buf_len = 0;
                    } else {
                        LOGW("SOCKS_CONNECT_ACK rejected: resp=[0x%02x, 0x%02x]", flow->socks_buf[0], flow->socks_buf[1]);
                        write_tcp(f, &flow->key, TCP_FLAG_RST | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                        close_tcp_flow_slot(f, idx);
                    }
                } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                    LOGW("SOCKS_CONNECT_ACK EOF or error: n=%zd errno=%d", n, errno);
                    write_tcp(f, &flow->key, TCP_FLAG_RST | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                    close_tcp_flow_slot(f, idx);
                }
            } else if (pfds[k].revents & (POLLERR | POLLHUP)) {
                LOGW("SOCKS_CONNECT_ACK poll revents=0x%x", pfds[k].revents);
                write_tcp(f, &flow->key, TCP_FLAG_RST | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                close_tcp_flow_slot(f, idx);
            }
            continue;
        }

        /* Connecting socket */
        if (flow->state == TCP_FLOW_CONNECTING) {
            if (pfds[k].revents & POLLOUT) {
                int err = 0;
                socklen_t len = sizeof(err);
                getsockopt(flow->sock, SOL_SOCKET, SO_ERROR, &err, &len);
                if (err == 0) {
                    /* Successfully connected to destination server! */
                    flow->state = TCP_FLOW_ESTABLISHED;
                    flow->last_seen = time(NULL);
                    /* Send synthetic SYN-ACK to client */
                    write_tcp(f, &flow->key, TCP_FLAG_SYN | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                    flow->server_seq += 1;
                } else {
                    /* Connection failed: send RST to client */
                    write_tcp(f, &flow->key, TCP_FLAG_RST | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                    close_tcp_flow_slot(f, idx);
                }
            } else if (pfds[k].revents & (POLLERR | POLLHUP)) {
                write_tcp(f, &flow->key, TCP_FLAG_RST | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                close_tcp_flow_slot(f, idx);
            }
            continue;
        }

        /* Established socket */
        if (flow->state == TCP_FLOW_ESTABLISHED || flow->state == TCP_FLOW_FIN_WAIT) {
            if (pfds[k].revents & POLLIN) {
                for (int iter = 0; iter < MAX_TCP_RECV_BURST; iter++) {
                    ssize_t n = recv(flow->sock, tcp_buf, sizeof(tcp_buf), 0);
                    if (n > 0) {
                        flow->last_seen = time(NULL);
                        /* Deliver server data to client */
                        write_tcp(f, &flow->key, TCP_FLAG_ACK | TCP_FLAG_PSH, flow->server_seq, flow->client_seq, tcp_buf, (uint32_t)n);
                        flow->server_seq += (uint32_t)n;
                    } else if (n == 0) {
                        /* Server sent FIN */
                        write_tcp(f, &flow->key, TCP_FLAG_FIN | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                        flow->server_seq += 1;
                        if (flow->state == TCP_FLOW_FIN_WAIT) {
                            close_tcp_flow_slot(f, idx);
                        } else {
                            flow->state = TCP_FLOW_SERVER_FIN;
                            flow->last_seen = time(NULL);
                            if (flow->sock >= 0) {
                                close(flow->sock);
                                flow->sock = -1;
                            }
                        }
                        break;
                    } else {
                        if (errno != EAGAIN && errno != EWOULDBLOCK) {
                            write_tcp(f, &flow->key, TCP_FLAG_RST | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                            close_tcp_flow_slot(f, idx);
                        }
                        break;
                    }
                }
            } else if (pfds[k].revents & (POLLERR | POLLHUP)) {
                write_tcp(f, &flow->key, TCP_FLAG_RST | TCP_FLAG_ACK, flow->server_seq, flow->client_seq, NULL, 0);
                close_tcp_flow_slot(f, idx);
            }
        }
    }
}

void netcap_forward_sweep_idle(netcap_forward_engine_t *f, uint32_t idle_secs) {
    time_t now = time(NULL);
    /* Sweep UDP */
    for (uint32_t i = 0; i < f->udp_capacity; i++) {
        if (f->udp_flows[i].occupied && (uint32_t)(now - f->udp_flows[i].last_seen) >= idle_secs) {
            close_udp_flow_slot(f, i);
        }
    }
    /* Sweep TCP */
    for (uint32_t i = 0; i < f->tcp_capacity; i++) {
        if (f->tcp_flows[i].occupied) {
            uint32_t timeout = idle_secs;
            if (f->tcp_flows[i].state != TCP_FLOW_ESTABLISHED && f->tcp_flows[i].state != TCP_FLOW_FIN_WAIT) {
                timeout = 10; /* 10 seconds timeout for connecting / SOCKS handshake */
            }
            if ((uint32_t)(now - f->tcp_flows[i].last_seen) >= timeout) {
                close_tcp_flow_slot(f, i);
            }
        }
    }
    /* Sweep ICMP (echo flows are short-lived; cap at 30s) */
    uint32_t icmp_idle = idle_secs < 30 ? idle_secs : 30;
    for (uint32_t i = 0; i < MAX_ICMP_FLOWS; i++) {
        if (f->icmp_flows[i].occupied && (uint32_t)(now - f->icmp_flows[i].last_seen) >= icmp_idle) {
            close_icmp_flow(&f->icmp_flows[i]);
        }
    }
    /* Sweep DNS-over-SOCKS5 flows (10s cap) */
    uint32_t dns_idle = idle_secs < DNS_SOCKS_TIMEOUT_SECS ? idle_secs : DNS_SOCKS_TIMEOUT_SECS;
    for (uint32_t i = 0; i < MAX_DNS_SOCKS_FLOWS; i++) {
        if (f->dns_socks_flows[i].occupied && (uint32_t)(now - f->dns_socks_flows[i].last_seen) >= dns_idle) {
            close_dns_socks_flow(&f->dns_socks_flows[i]);
        }
    }
}

void netcap_forward_reset_flows(netcap_forward_engine_t *f) {
    if (!f) return;
    clear_dns_resp_cache(f);
    /* Close all UDP sockets so stale NAT/carrier bindings recreate immediately */
    for (uint32_t i = 0; i < f->udp_capacity; i++) {
        if (f->udp_flows[i].occupied) {
            close_udp_flow_slot(f, i);
        }
    }
    /* Close all in-flight DNS-over-SOCKS5 sockets */
    for (uint32_t i = 0; i < MAX_DNS_SOCKS_FLOWS; i++) {
        if (f->dns_socks_flows[i].occupied) {
            close_dns_socks_flow(&f->dns_socks_flows[i]);
        }
    }
    /* Send TCP RST|ACK to the local TUN client before closing TCP sockets so apps retry cleanly */
    for (uint32_t i = 0; i < f->tcp_capacity; i++) {
        if (f->tcp_flows[i].occupied) {
            tcp_flow_t *flow = &f->tcp_flows[i];
            if (f->tun_fd >= 0 && flow->state != TCP_FLOW_CLOSED) {
                write_tcp(f, &flow->key, TCP_FLAG_RST | TCP_FLAG_ACK,
                          flow->server_seq, flow->client_seq, NULL, 0);
            }
            close_tcp_flow_slot(f, i);
        }
    }
    /* Close all ICMP echo sockets */
    for (uint32_t i = 0; i < MAX_ICMP_FLOWS; i++) {
        if (f->icmp_flows[i].occupied) {
            close_icmp_flow(&f->icmp_flows[i]);
        }
    }
}
