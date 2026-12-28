#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <time.h>
#include "common.h"

typedef struct scanner scanner_t;

typedef enum {
    PROTO_TCP = 6,
    PROTO_UDP = 17,
    PROTO_ICMP = 1
} proto_t;

typedef struct {
    char src_ip[64];
    uint32_t source, destination; // host order IPv4
    uint16_t payload_bytes;
    proto_t proto;
    uint16_t src_port;
    uint16_t dst_port; // 0 if not applicable
    uint8_t tcp_flags; // 0 if not tcp
    time_t ts;
} pkt_sig_t;

// Callback invoked when a scan session is considered finished.
typedef void (*scan_done_cb)(const scan_event_t* ev, void* user);

scanner_t* scanner_create(void);
void scanner_destroy(scanner_t* s);

void scanner_set_log_level(scanner_t* s, log_level_t lvl);

// Ingest packet signature.
void scanner_ingest(scanner_t* s, const pkt_sig_t* p);

// Expire sessions inactive for timeout_sec and emit events via cb.
void scanner_expire(scanner_t* s, time_t now, int timeout_sec, scan_done_cb cb, void* user);

// Snapshot of currently active scanner (for UI). Returns count.
size_t scanner_active_snapshot(scanner_t* s, scan_event_t* out, size_t max_out);

// Lightweight per-source stats for interactive (F8) DDoS analysis.
typedef struct {
    char ip[64];
    time_t first_ts;
    time_t last_ts;
    uint32_t pkt_count;
    uint32_t tcp_syn;
    uint32_t tcp_ack;
    uint32_t udp_pkt;
    uint32_t icmp_pkt;
    uint32_t unique_ports;
} ddos_stat_t;

// Snapshot of active sources with counters (best-effort). Returns number written.
size_t scanner_ddos_snapshot(scanner_t* s, ddos_stat_t* out, size_t max_out);

