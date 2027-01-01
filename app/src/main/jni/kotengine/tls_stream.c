#include "tls_stream.h"
#include <string.h>

static bool expired(const tls_partial_t *s, time_t now) {
    return now < s->started || now - s->started >= 5;
}
void tls_stream_expire(tls_stream_t *state, time_t now) {
    if (!state) return;
    for (size_t i=0; i<16; i++) {
        tls_partial_t *s=&state->slots[i];
        if (s->used && expired(s,now)) memset(s,0,sizeof(*s));
    }
}
bool tls_stream_feed(tls_stream_t *state, uint64_t id, uint32_t seq, time_t now,
                     const uint8_t *data, size_t len, netcap_l7_info_t *info) {
    if (!state || !id || !info || !data || !len) return false;
    tls_partial_t *s=&state->slots[id%16];
    if (s->used && expired(s,now)) memset(s,0,sizeof(*s));
    if (s->used && s->id!=id) return false;
    if (s->used && s->next!=seq) {
        /* Exact retransmits are harmless. Discard ambiguous gaps/overlaps. */
        size_t back=(uint32_t)(s->next-seq);
        if (back<=s->used && len<=back && !memcmp(s->bytes+s->used-back,data,len)) return false;
        memset(s,0,sizeof(*s));
        return false;
    }
    if (!s->used) {
        if (data[0]!=22 || (len>1 && data[1]!=3) || (len>5 && data[5]!=1)) return false;
        s->id=id; s->started=now;
    }
    size_t room=sizeof(s->bytes)-s->used;
    size_t take=len<room ? len : room;
    memcpy(s->bytes+s->used,data,take);
    s->used+=take;
    s->next=seq+(uint32_t)take;
    if (s->used<5) return false;
    size_t record=5+((size_t)s->bytes[3]<<8)+s->bytes[4];
    if (s->bytes[1]!=3 || record<9 || record>sizeof(s->bytes) ||
            (s->used>=6 && s->bytes[5]!=1)) {
        memset(s,0,sizeof(*s));
        return false;
    }
    if (s->used<record) return false;
    netcap_l7_info_t tls;
    bool found=netcap_l7_inspect(6,0,443,s->bytes,record,&tls) && tls.has_ja4;
    if (found) *info=tls;
    memset(s,0,sizeof(*s));
    return found;
}
