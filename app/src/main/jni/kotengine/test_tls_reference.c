#include "l7_inspect.h"
#include "tls_stream.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>

/* FoxIO JA4 technical_details/JA4.md, final JA4_r example, with added GREASE. */
int main(void) {
    const uint16_t c[] = {0x0a0a,0x1301,0x1302,0x1303,0xc02b,0xc02f,0xc02c,0xc030,
        0xcca9,0xcca8,0xc013,0xc014,0x009c,0x009d,0x002f,0x0035};
    const uint16_t e[] = {0x001b,0,0x33,0x10,0x4469,0x17,0x2d,0xd,5,0x23,0x12,0x2b,
        0xff01,0xb,0xa,0x15,0xfafa};
    const uint16_t s[] = {0x0403,0x0804,0x0401,0x0503,0x0805,0x0501,0x0806,0x0601};
    const char *expected = "t13d1516h2_8daaf6152771_e5627efa2ab1";
    kotengine_ja4_t fp = kotengine_generate_ja4_full(false,0x304,true,c,16,e,17,"h2",s,8);
    assert(fp.valid && strcmp(fp.ja4,expected)==0);
    fp = kotengine_generate_ja4_full(true,0x304,true,c,16,e,17,"h3",s,8);
    assert(fp.valid && !strncmp(fp.ja4,"q13d1516h3",10));
    assert(!kotengine_generate_ja4(false,0x303,false,NULL,1,NULL,0,NULL).valid);
    uint8_t bytes[512] = {22,3,1,0,0,1,0,0,0,3,3};
    size_t n=44;
    #define ADD16(x) do {bytes[n++]=(uint8_t)((x)>>8); bytes[n++]=(uint8_t)(x);} while(0)
    ADD16(32);
    for (int i=0;i<16;i++) ADD16(c[i]);
    ADD16(256);
    size_t length=n;
    ADD16(0);
    for (int i=0;i<17;i++) {
        ADD16(e[i]);
        switch(e[i]) {
            case 0: ADD16(6); ADD16(4); bytes[n++]=0; ADD16(1); bytes[n++]='a'; break;
            case 16: ADD16(5); ADD16(3); bytes[n++]=2; bytes[n++]='h'; bytes[n++]='2'; break;
            case 13: ADD16(18); ADD16(16); for(int j=0;j<8;j++) ADD16(s[j]); break;
            case 43: ADD16(5); bytes[n++]=4; ADD16(0x1a1a); ADD16(0x304); break;
            default: ADD16(0);
        }
    }
    assert(n<256);
    bytes[length+1]=n-length-2;
    bytes[4]=n-5; bytes[8]=n-9;
    netcap_l7_info_t out;
    assert(netcap_l7_inspect(6,1234,443,bytes,n,&out));
    assert(out.has_ja4 && !strcmp(out.ja4,expected));
    for(size_t j=1;j<n;j++){
        netcap_l7_inspect(6,1234,443,bytes,j,&out);
        assert(!out.has_ja4);
    }
    netcap_l7_inspect(17,1234,443,bytes,n,&out);
    assert(!out.has_ja4);
    static tls_stream_t stream;
    for (size_t split=1;split<n;split++) {
        assert(!tls_stream_feed(&stream,1,100,10,bytes,split,&out));
        assert(!tls_stream_feed(&stream,1,100,11,bytes,split,&out));
        assert(tls_stream_feed(&stream,1,100+split,12,bytes+split,n-split,&out));
        assert(!strcmp(out.ja4,expected));
    }
    assert(!tls_stream_feed(&stream,1,100,13,bytes,45,&out));
    assert(!tls_stream_feed(&stream,1,146,14,bytes+45,n-45,&out));
    assert(!tls_stream_feed(&stream,1,100,15,bytes,45,&out));
    tls_stream_expire(&stream,21);
    assert(!tls_stream_feed(&stream,1,145,21,bytes+45,n-45,&out));
    bytes[8]--;
    netcap_l7_inspect(6,1234,443,bytes,n,&out);
    assert(!out.has_ja4);
    printf("Reference passed, %zu incomplete prefixes rejected\n", n-1);
}
