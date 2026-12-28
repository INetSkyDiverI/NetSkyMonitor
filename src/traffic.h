#pragma once
#include "scanner.h"

typedef struct {
    uint32_t source;
    uint32_t peers[32];
    unsigned count;
    time_t start, last_alert;
} peer_window_t;

typedef struct {
    uint32_t source, largest_peer;
    time_t start, last_alert;
    uint64_t bytes, typical, largest_bytes;
    unsigned samples;
    uint16_t port;
} outbound_t;

typedef struct {
    peer_window_t internal[1024];
    outbound_t outbound[1024];
} traffic_t;

void traffic_record(traffic_t *traffic, const pkt_sig_t *packet);
void traffic_tick(traffic_t *traffic, time_t now, scan_done_cb cb, void *user);
