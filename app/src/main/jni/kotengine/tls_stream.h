#ifndef KOTSAFE_TLS_STREAM_H
#define KOTSAFE_TLS_STREAM_H
#include "l7_inspect.h"
#include <time.h>

/* Worker-owned. At most 16 simultaneous partial hellos with a 5s deadline. */
typedef struct {
    uint64_t id;
    uint32_t next;
    time_t started;
    size_t used;
    uint8_t bytes[16389];
} tls_partial_t;
typedef struct { tls_partial_t slots[16]; } tls_stream_t;
void tls_stream_expire(tls_stream_t *state, time_t now);
bool tls_stream_feed(tls_stream_t *state, uint64_t id, uint32_t seq, time_t now,
                     const uint8_t *data, size_t len, netcap_l7_info_t *info);
#endif
