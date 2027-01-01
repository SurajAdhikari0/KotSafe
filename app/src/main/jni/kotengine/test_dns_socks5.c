#define _POSIX_C_SOURCE 200809L
#include "capture_engine.h"
#include "forward.h"
#include <arpa/inet.h>
#include <assert.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int listen_fd;
    uint8_t last_atyp;
    uint8_t last_dst_ip[16];
    uint16_t last_dst_port;
    uint8_t last_query[256];
    uint32_t last_query_len;
    int connections;
    volatile int stop;
    int reply_dns;
    uint8_t reply_payload[64];
    uint32_t reply_len;
    pthread_mutex_t lock;
} mock_socks5_t;

static int read_exact(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, buf + got, n - got, 0);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static void *mock_socks5_thread(void *arg) {
    mock_socks5_t *m = (mock_socks5_t *)arg;
    while (!m->stop) {
        struct pollfd p = {.fd = m->listen_fd, .events = POLLIN};
        if (poll(&p, 1, 50) <= 0) continue;
        int c = accept(m->listen_fd, NULL, NULL);
        if (c < 0) continue;

        uint8_t hdr[3] = {0};
        if (read_exact(c, hdr, 2) == 0 && hdr[0] == 0x05 && hdr[1] > 0) {
            uint8_t methods[255];
            if (read_exact(c, methods, hdr[1]) == 0) {
                uint8_t sel[2] = {0x05, 0x00};
                assert(send(c, sel, 2, 0) == 2);
                uint8_t req[4];
                if (read_exact(c, req, 4) == 0 && req[0] == 0x05 && req[1] == 0x01) {
                    uint8_t dst_ip[16] = {0};
                    size_t ip_len = (req[3] == 0x04) ? 16 : 4;
                    if (read_exact(c, dst_ip, ip_len) == 0) {
                        uint8_t port_buf[2];
                        if (read_exact(c, port_buf, 2) == 0) {
                            uint16_t port = (uint16_t)(((uint16_t)port_buf[0] << 8) | port_buf[1]);
                            pthread_mutex_lock(&m->lock);
                            m->last_atyp = req[3];
                            memset(m->last_dst_ip, 0, sizeof(m->last_dst_ip));
                            memcpy(m->last_dst_ip, dst_ip, ip_len);
                            m->last_dst_port = port;
                            m->connections++;
                            int do_reply = m->reply_dns;
                            pthread_mutex_unlock(&m->lock);

                            uint8_t ok[10] = {0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
                            assert(send(c, ok, sizeof(ok), 0) == (ssize_t)sizeof(ok));

                            if (do_reply) {
                                uint8_t qlen_buf[2];
                                if (read_exact(c, qlen_buf, 2) == 0) {
                                    uint32_t qlen = ((uint32_t)qlen_buf[0] << 8) | qlen_buf[1];
                                    if (qlen <= sizeof(m->last_query)) {
                                        uint8_t qbuf[256];
                                        if (read_exact(c, qbuf, qlen) == 0) {
                                            pthread_mutex_lock(&m->lock);
                                            memcpy(m->last_query, qbuf, qlen);
                                            m->last_query_len = qlen;
                                            uint8_t frame[66];
                                            frame[0] = (uint8_t)(m->reply_len >> 8);
                                            frame[1] = (uint8_t)(m->reply_len & 0xFF);
                                            memcpy(frame + 2, m->reply_payload, m->reply_len);
                                            /* Echo client txid */
                                            frame[2] = qbuf[0];
                                            frame[3] = qbuf[1];
                                            uint32_t total = 2u + m->reply_len;
                                            pthread_mutex_unlock(&m->lock);
                                            assert(send(c, frame, total, 0) == (ssize_t)total);
                                        }
                                    }
                                }
                            } else {
                                /* Keep TCP SYN-ACK connection open briefly for verification */
                                struct pollfd cp = {.fd = c, .events = POLLIN};
                                poll(&cp, 1, 200);
                            }
                        }
                    }
                }
            }
        }
        close(c);
    }
    return NULL;
}

static int readable(int fd, int ms) {
    struct pollfd p = {.fd = fd, .events = POLLIN};
    return poll(&p, 1, ms) > 0;
}

static ssize_t recv_next_udp(int fd, uint8_t *buf, size_t cap, int ms) {
    for (int i = 0; i < 8; i++) {
        if (!readable(fd, ms)) return -1;
        ssize_t n = recv(fd, buf, cap, 0);
        if (n >= 28 && (buf[0] >> 4) == 4 && buf[9] == 17) return n;
    }
    return -1;
}

static void send_udp_dns_v4(int fd, const char *dst_ip, uint16_t dport, const uint8_t *dns, size_t dns_len) {
    uint8_t pkt[256] = {0};
    uint32_t udp_len = (uint32_t)(8 + dns_len);
    uint32_t total = 20 + udp_len;
    pkt[0] = 0x45;
    pkt[2] = (uint8_t)(total >> 8); pkt[3] = (uint8_t)total;
    pkt[8] = 64;
    pkt[9] = 17;
    assert(inet_pton(AF_INET, "10.215.173.1", pkt + 12) == 1);
    assert(inet_pton(AF_INET, dst_ip, pkt + 16) == 1);
    pkt[20] = 0xC0; pkt[21] = 0x01; /* src port 49153 */
    pkt[22] = (uint8_t)(dport >> 8); pkt[23] = (uint8_t)dport;
    pkt[24] = (uint8_t)(udp_len >> 8); pkt[25] = (uint8_t)udp_len;
    memcpy(pkt + 28, dns, dns_len);
    assert(send(fd, pkt, total, 0) == (ssize_t)total);
}

static void send_udp_dns_v6(int fd, const char *dst_ip, uint16_t dport, const uint8_t *dns, size_t dns_len) {
    uint8_t pkt[256] = {0};
    uint32_t udp_len = (uint32_t)(8 + dns_len);
    uint32_t total = 40 + udp_len;
    pkt[0] = 0x60;
    pkt[4] = (uint8_t)(udp_len >> 8); pkt[5] = (uint8_t)udp_len;
    pkt[6] = 17;
    pkt[7] = 64;
    assert(inet_pton(AF_INET6, "fd00:1::1", pkt + 8) == 1);
    assert(inet_pton(AF_INET6, dst_ip, pkt + 24) == 1);
    pkt[40] = 0xC0; pkt[41] = 0x02; /* src port 49154 */
    pkt[42] = (uint8_t)(dport >> 8); pkt[43] = (uint8_t)dport;
    pkt[44] = (uint8_t)(udp_len >> 8); pkt[45] = (uint8_t)udp_len;
    memcpy(pkt + 48, dns, dns_len);
    assert(send(fd, pkt, total, 0) == (ssize_t)total);
}

static void send_tcp_syn_v4(int fd, const char *dst_ip, uint16_t sport, uint16_t dport) {
    uint8_t pkt[40] = {0};
    pkt[0] = 0x45; pkt[3] = 40; pkt[8] = 64; pkt[9] = 6;
    assert(inet_pton(AF_INET, "10.215.173.1", pkt + 12) == 1);
    assert(inet_pton(AF_INET, dst_ip, pkt + 16) == 1);
    pkt[20] = (uint8_t)(sport >> 8); pkt[21] = (uint8_t)sport;
    pkt[22] = (uint8_t)(dport >> 8); pkt[23] = (uint8_t)dport;
    pkt[27] = 100; pkt[32] = 0x50; pkt[33] = 0x02;
    pkt[34] = 0xff; pkt[35] = 0xff;
    assert(send(fd, pkt, 40, 0) == 40);
}

static int mock_protect_cb(int fd, void *unused) {
    (void)fd; (void)unused;
    return 0;
}

static void build_minimal_dns_query(uint8_t out[29], uint16_t txid) {
    memset(out, 0, 29);
    out[0] = (uint8_t)(txid >> 8); out[1] = (uint8_t)(txid & 0xFF);
    out[2] = 0x01; out[5] = 0x01; /* RD=1, QDCOUNT=1 */
    const uint8_t q[] = {7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1};
    memcpy(out + 12, q, sizeof(q));
}

int main(void) {
    int tun[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, tun) == 0);

    /* Start mock SOCKS5 server on 127.0.0.1:<ephemeral> */
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    struct sockaddr_in saddr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(bind(lfd, (struct sockaddr *)&saddr, sizeof(saddr)) == 0);
    assert(listen(lfd, 8) == 0);
    socklen_t slen = sizeof(saddr);
    assert(getsockname(lfd, (struct sockaddr *)&saddr, &slen) == 0);
    uint16_t socks_port = ntohs(saddr.sin_port);

    mock_socks5_t mock = {0};
    mock.listen_fd = lfd;
    mock.reply_dns = 1;
    mock.reply_len = 16;
    mock.reply_payload[2] = 0x81; mock.reply_payload[3] = 0x80;
    pthread_mutex_init(&mock.lock, NULL);
    pthread_t th;
    assert(pthread_create(&th, NULL, mock_socks5_thread, &mock) == 0);

    /* Bind a local UDP socket representing direct physical network leak target */
    int leak_udp = socket(AF_INET, SOCK_DGRAM, 0);
    assert(leak_udp >= 0);
    struct sockaddr_in uaddr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(bind(leak_udp, (struct sockaddr *)&uaddr, sizeof(uaddr)) == 0);
    socklen_t ulen = sizeof(uaddr);
    assert(getsockname(leak_udp, (struct sockaddr *)&uaddr, &ulen) == 0);
    uint16_t leak_port = ntohs(uaddr.sin_port);

    netcap_engine_config_t cfg = {.max_connections = 64, .idle_timeout_secs = 120, .log_ring_capacity = 64};
    netcap_engine_t *engine = netcap_engine_create(&cfg);
    assert(engine);
    netcap_forward_engine_t *fwd = netcap_forward_create(tun[0]);
    assert(fwd);
    netcap_forward_set_protect_cb(fwd, mock_protect_cb, NULL);
    netcap_engine_attach_forward(engine, fwd);
    assert(netcap_engine_set_socks5_proxy(engine, "127.0.0.1", socks_port) == 0);
    /* Private ISP DNS must be sanitized back to public 1.1.1.1 inside SOCKS5 mode */
    assert(netcap_engine_set_custom_dns(engine, "192.168.1.1") == 0);
    assert(netcap_engine_start(engine, tun[0], NULL, NULL) == 0);

    /* 1. IPv4 UDP DNS query to virtual DNS 10.215.173.2:53 -> SOCKS5 CONNECT 1.1.1.1:53 -> UDP reply from 10.215.173.2 */
    uint8_t query[29];
    build_minimal_dns_query(query, 0x1234);
    send_udp_dns_v4(tun[1], "10.215.173.2", 53, query, sizeof(query));
    assert(readable(tun[1], 2000));
    uint8_t reply[256];
    ssize_t rn = recv(tun[1], reply, sizeof(reply), 0);
    assert(rn == 20 + 8 + 16);
    assert((reply[0] >> 4) == 4 && reply[9] == 17);
    assert(reply[12] == 10 && reply[13] == 215 && reply[14] == 173 && reply[15] == 2);
    assert(reply[28] == 0x12 && reply[29] == 0x34 && reply[30] == 0x81);
    pthread_mutex_lock(&mock.lock);
    assert(mock.last_atyp == 0x01 && mock.last_dst_port == 53);
    assert(mock.last_dst_ip[0] == 1 && mock.last_dst_ip[1] == 1 && mock.last_dst_ip[2] == 1 && mock.last_dst_ip[3] == 1);
    assert(mock.last_query_len == sizeof(query));
    pthread_mutex_unlock(&mock.lock);
    puts("IPv4 UDP DNS tunneled via SOCKS5 TCP to 1.1.1.1:53 (private ISP DNS ignored): OK");

    /* 2. Custom public IPv4 DNS (8.8.8.8) + IPv6 UDP DNS query preserves IPv6 reply src */
    assert(netcap_engine_set_custom_dns(engine, "8.8.8.8") == 0);
    build_minimal_dns_query(query, 0x5678);
    send_udp_dns_v6(tun[1], "2606:4700:4700::1111", 53, query, sizeof(query));
    assert(readable(tun[1], 2000));
    rn = recv(tun[1], reply, sizeof(reply), 0);
    assert(rn == 40 + 8 + 16);
    assert((reply[0] >> 4) == 6 && reply[6] == 17);
    uint8_t expect_v6[16];
    assert(inet_pton(AF_INET6, "2606:4700:4700::1111", expect_v6) == 1);
    assert(memcmp(reply + 8, expect_v6, 16) == 0);
    assert(reply[48] == 0x56 && reply[49] == 0x78);
    pthread_mutex_lock(&mock.lock);
    assert(mock.last_atyp == 0x01 && mock.last_dst_port == 53);
    assert(mock.last_dst_ip[0] == 8 && mock.last_dst_ip[1] == 8 && mock.last_dst_ip[2] == 8 && mock.last_dst_ip[3] == 8);
    pthread_mutex_unlock(&mock.lock);
    puts("IPv6 UDP DNS tunneled via SOCKS5 TCP to 8.8.8.8:53 with IPv6 src preserved: OK");

    /* 3. TCP port 53 to virtual DNS 10.215.173.2:53 -> SOCKS5 CONNECT 8.8.8.8:53, SYN-ACK src = 10.215.173.2 */
    pthread_mutex_lock(&mock.lock);
    mock.reply_dns = 0;
    mock.last_dst_ip[0] = 0;
    pthread_mutex_unlock(&mock.lock);
    send_tcp_syn_v4(tun[1], "10.215.173.2", 49160, 53);
    assert(readable(tun[1], 2000));
    rn = recv(tun[1], reply, sizeof(reply), 0);
    assert(rn >= 40 && (reply[0] >> 4) == 4 && reply[9] == 6);
    assert(reply[12] == 10 && reply[13] == 215 && reply[14] == 173 && reply[15] == 2);
    assert((reply[33] & 0x12) == 0x12); /* SYN|ACK */
    pthread_mutex_lock(&mock.lock);
    assert(mock.last_dst_ip[0] == 8 && mock.last_dst_ip[1] == 8 && mock.last_dst_ip[2] == 8 && mock.last_dst_ip[3] == 8);
    assert(mock.last_dst_port == 53);
    pthread_mutex_unlock(&mock.lock);
    puts("TCP/53 to virtual DNS redirected over SOCKS5 to 8.8.8.8:53 with virtual src preserved: OK");

    /* 4. Non-53 UDP (including 5353 and arbitrary ports) never reaches direct UDP socket */
    send_udp_dns_v4(tun[1], "127.0.0.1", leak_port, query, sizeof(query));
    send_udp_dns_v4(tun[1], "127.0.0.1", 5353, query, sizeof(query));
    assert(!readable(leak_udp, 150));
    puts("Non-53 UDP dropped while SOCKS5 active (no direct leak): OK");

    /* 5. Forward DNS response cache hits with rewritten txid (0 extra SOCKS5 connections) and clears on target change */
    uint8_t cacheable_resp[] = {
        0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
        0x00, 0x01, 0x00, 0x01,
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
        93, 184, 216, 34
    };
    pthread_mutex_lock(&mock.lock);
    mock.reply_dns = 1;
    mock.reply_len = sizeof(cacheable_resp);
    memcpy(mock.reply_payload, cacheable_resp, sizeof(cacheable_resp));
    int conns_before_cache = mock.connections;
    pthread_mutex_unlock(&mock.lock);

    build_minimal_dns_query(query, 0x2222);
    send_udp_dns_v4(tun[1], "10.215.173.2", 53, query, sizeof(query));
    rn = recv_next_udp(tun[1], reply, sizeof(reply), 2000);
    assert(rn == 20 + 8 + (ssize_t)sizeof(cacheable_resp));
    assert(reply[28] == 0x22 && reply[29] == 0x22);
    pthread_mutex_lock(&mock.lock);
    assert(mock.connections == conns_before_cache + 1);
    pthread_mutex_unlock(&mock.lock);

    /* Second query for same domain with different txid must hit cache (0 new SOCKS5 connections) */
    build_minimal_dns_query(query, 0x9ABC);
    send_udp_dns_v4(tun[1], "10.215.173.2", 53, query, sizeof(query));
    rn = recv_next_udp(tun[1], reply, sizeof(reply), 2000);
    assert(rn == 20 + 8 + (ssize_t)sizeof(cacheable_resp));
    assert(reply[28] == 0x9A && reply[29] == 0xBC);
    pthread_mutex_lock(&mock.lock);
    assert(mock.connections == conns_before_cache + 1);
    pthread_mutex_unlock(&mock.lock);

    /* Changing DNS target clears cache so next query goes upstream through SOCKS5 */
    netcap_forward_set_socks5_dns_target(fwd, "1.1.1.1");
    build_minimal_dns_query(query, 0xDEF0);
    send_udp_dns_v4(tun[1], "10.215.173.2", 53, query, sizeof(query));
    rn = recv_next_udp(tun[1], reply, sizeof(reply), 2000);
    assert(rn == 20 + 8 + (ssize_t)sizeof(cacheable_resp));
    assert(reply[28] == 0xDE && reply[29] == 0xF0);
    pthread_mutex_lock(&mock.lock);
    assert(mock.connections == conns_before_cache + 2);
    pthread_mutex_unlock(&mock.lock);
    puts("Forward DNS cache hit (txid rewrite, 0 extra SOCKS5 handshakes) & invalidation: OK");

    /* 6. Fail-closed when SOCKS5 proxy is unreachable (never falls back to direct UDP) */
    mock.stop = 1;
    pthread_join(th, NULL);
    close(lfd);
    netcap_engine_stop(engine);
    netcap_forward_set_socks5_proxy(fwd, "127.0.0.1", socks_port);
    netcap_flow_key_t direct_key = {0};
    direct_key.family = 4;
    direct_key.proto = 17;
    assert(inet_pton(AF_INET, "10.215.173.1", direct_key.src_ip) == 1);
    assert(inet_pton(AF_INET, "127.0.0.1", direct_key.dst_ip) == 1);
    direct_key.src_port = 49170;
    direct_key.dst_port = 53;
    uint8_t raw_dns[20 + 8 + sizeof(query)] = {0};
    memcpy(raw_dns + 28, query, sizeof(query));
    int u_rc = netcap_forward_handle_udp(fwd, &direct_key, raw_dns, sizeof(raw_dns), 20, 8, direct_key.dst_ip);
    assert(u_rc == 0 || u_rc == -1);
    for (int i = 0; i < 10; i++) {
        netcap_forward_poll_replies(fwd);
        struct timespec pause = {.tv_nsec = 10000000};
        nanosleep(&pause, NULL);
    }
    assert(!readable(leak_udp, 150));
    assert(!readable(tun[1], 50));
    puts("Unreachable SOCKS5 proxy fails closed for UDP DNS: OK");

    netcap_forward_destroy(fwd);
    netcap_engine_destroy(engine);
    pthread_mutex_destroy(&mock.lock);
    close(leak_udp);
    close(tun[0]);
    close(tun[1]);
    puts("ALL DNS-OVER-SOCKS5 LEAK PREVENTION TESTS PASSED!");
    return 0;
}
