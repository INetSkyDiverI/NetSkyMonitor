#include "scanner.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static int alerts;
static void check(const scan_event_t *ev, void *expected) {
    assert(expected && strstr(ev->scan_type, expected));
    assert(ev->evidence[0]);
    if (strstr(ev->scan_type, "scan")) assert(!strcmp(ev->destination_ip, "8.8.8.8"));
    alerts++;
}

int main(void) {
    scanner_t *s = scanner_create();
    assert(s);
    scanner_set_log_level(s, LOG_MEDIUM);
    pkt_sig_t p = {.src_ip="10.0.0.1", .source=0x0a000001, .destination=0x0a000002,
                   .ts=1000, .proto=PROTO_TCP, .dst_port=22, .tcp_flags=2};
    for (int i=0; i<1000; i++) scanner_ingest(s, &p);
    scanner_expire(s, 1011, 10, check, NULL);
    for (int i=0; i<8; i++) {
        p.ts=1100;
        p.destination=0x0a000010+i;
        scanner_ingest(s, &p);
    }
    scanner_expire(s, 1111, 10, check, "LATERAL_SWEEP");
    assert(alerts == 1);
    p.destination=0x08080808;
    p.payload_bytes=1000;
    p.tcp_flags=0x18;
    for (int i=0; i<7; i++) {
        p.ts=1200+60*i;
        for (int j=0; j<(i==6 ? 110000 : 100); j++) scanner_ingest(s, &p);
        scanner_expire(s,p.ts+60,10,check,"OUTBOUND_ANOMALY");
        assert(alerts == (i==6 ? 2 : 1));
    }
    p.payload_bytes=0;
    const unsigned flags[] = {2,1,0,0x29,0x10,0x11,0};
    const char *names[] = {"SYN","FIN scan","NULL","XMAS","ACK scan","FIN/ACK","UDP"};
    for (int i=0; i<7; i++) {
        p.ts=1800+30*i;
        p.tcp_flags=flags[i];
        p.proto=i==6 ? PROTO_UDP : PROTO_TCP;
        for (int j=1; j<=32; j++) {
            p.dst_port=j;
            scanner_ingest(s,&p);
        }
        scanner_expire(s,p.ts+11,10,check,(void*)names[i]);
        assert(alerts == i+3);
    }
    p.ts=2100;
    p.src_port=53;
    for (int j=0; j<150; j++) {
        p.dst_port=40000+j;
        scanner_ingest(s,&p);
    }
    scanner_expire(s,2111,10,check,NULL);
    scanner_destroy(s);
    puts("OK");
}
