#include "scanner.h"
#include "traffic.h"
#include <arpa/inet.h>

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <pthread.h>

#define MAX_ACTIVE 1024
#define PORT_HASH_BUCKETS 2048

typedef enum { SYN, FIN, NULL_FLAGS, XMAS, ACK, MAIMON, UDP, PATTERNS } pattern_t;
static const char *const labels[PATTERNS] = {
    "TCP SYN scan", "TCP FIN scan", "TCP NULL scan", "TCP XMAS scan",
    "TCP ACK scan (possible Window)", "TCP FIN/ACK scan", "UDP scan"
};

typedef struct {
    bool used;
    uint16_t ports[PATTERNS][64];
    unsigned counts[PATTERNS];
    uint32_t target;
    char ip[64];
    time_t first_ts;
    time_t last_ts;

    // Heuristics
    uint32_t pkt_count;
    uint32_t tcp_syn;
    uint32_t tcp_ack;
    uint32_t tcp_fin;
    uint32_t tcp_xmas;
    uint32_t tcp_null;
    uint32_t udp_pkt;
    uint32_t icmp_pkt;

    // approx unique ports: small hashed bitset
    uint8_t port_bits[PORT_HASH_BUCKETS/8];
    uint32_t unique_ports;

    uint16_t last_port;
    uint8_t last_flags;
} scan_state_t;

struct scanner {
    pthread_mutex_t mu;
    log_level_t lvl;
    scan_state_t st[MAX_ACTIVE];
    traffic_t traffic;
};

static void bitset_set(uint8_t* bs, size_t bit) {
    bs[bit/8] |= (uint8_t)(1u << (bit%8));
}
static bool bitset_get(const uint8_t* bs, size_t bit) {
    return (bs[bit/8] & (uint8_t)(1u << (bit%8))) != 0;
}

static size_t port_hash(uint16_t port) {
    // simple mix
    uint32_t x = port;
    x ^= x >> 7;
    x *= 0x9e3779b1u;
    return (size_t)(x % PORT_HASH_BUCKETS);
}

static scan_state_t* find_or_alloc(scanner_t* s, const char* ip, uint32_t target, time_t now) {
    // find
    for (size_t i=0;i<MAX_ACTIVE;i++) {
        if (s->st[i].used && s->st[i].target == target && strcmp(s->st[i].ip, ip)==0) return &s->st[i];
    }
    // alloc empty
    for (size_t i=0;i<MAX_ACTIVE;i++) {
        if (!s->st[i].used) {
            scan_state_t* st = &s->st[i];
            memset(st, 0, sizeof(*st));
            st->used = true;
            snprintf(st->ip, sizeof(st->ip), "%s", ip);
            st->first_ts = now;
            st->last_ts = now;
            return st;
        }
    }
    // fallback: evict oldest
    size_t oldest = 0;
    for (size_t i=1;i<MAX_ACTIVE;i++) {
        if (!s->st[i].used) continue;
        if (s->st[i].last_ts < s->st[oldest].last_ts) oldest = i;
    }
    scan_state_t* st = &s->st[oldest];
    memset(st, 0, sizeof(*st));
    st->used = true;
    snprintf(st->ip, sizeof(st->ip), "%s", ip);
    st->first_ts = now;
    st->last_ts = now;
    return st;
}

scanner_t* scanner_create(void) {
    scanner_t* s = (scanner_t*)calloc(1, sizeof(scanner_t));
    if (!s) return NULL;
    pthread_mutex_init(&s->mu, NULL);
    s->lvl = LOG_MEDIUM;
    return s;
}

void scanner_destroy(scanner_t* s) {
    if (!s) return;
    pthread_mutex_destroy(&s->mu);
    free(s);
}

void scanner_set_log_level(scanner_t* s, log_level_t lvl) {
    if (!s) return;
    pthread_mutex_lock(&s->mu);
    s->lvl = lvl;
    pthread_mutex_unlock(&s->mu);
}

// Count independent port observations per packet family. Never infer the tool.
static int pattern(const pkt_sig_t *p) {
    // Exclude common service replies to client ephemeral ports from scan evidence.
    if (p->dst_port >= 32768 && (p->src_port == 53 || p->src_port == 123 ||
        p->src_port == 443 || p->src_port == 80 || p->src_port == 22)) return -1;
    if (p->proto == PROTO_UDP) return UDP;
    if (p->proto != PROTO_TCP || p->payload_bytes) return -1;
    switch (p->tcp_flags) {
        case 2: return SYN;
        case 1: return FIN;
        case 0: return NULL_FLAGS;
        case 0x29: return XMAS;
        case 0x10: return ACK;
        case 0x11: return MAIMON;
        default: return -1;
    }
}

static void record_pattern(scan_state_t *st, const pkt_sig_t *p, int kind) {
    // Control packets on previously observed connections are weak evidence.
    if (kind == ACK || kind == MAIMON || kind == FIN) {
        for (unsigned i = 0; i < st->counts[SYN]; i++)
            if (st->ports[SYN][i] == p->dst_port) return;
    }
    unsigned count = st->counts[kind];
    if (count >= 64) return;
    for (unsigned i = 0; i < count; i++)
        if (st->ports[kind][i] == p->dst_port) return;
    st->ports[kind][count] = p->dst_port;
    st->counts[kind]++;
}

void scanner_ingest(scanner_t* s, const pkt_sig_t* p) {
    if (!s || !p) return;
    pthread_mutex_lock(&s->mu);
    traffic_record(&s->traffic, p);
    int kind = pattern(p);
    scan_state_t* st = find_or_alloc(s, p->src_ip, p->destination, p->ts);
    st->target = p->destination;
    if (kind >= 0 && p->dst_port) record_pattern(st, p, kind);
    st->last_ts = p->ts;
    st->pkt_count++;

    if (p->proto == PROTO_TCP) {
        if (kind == SYN) st->tcp_syn++;
        if (p->tcp_flags & 0x10) st->tcp_ack++;
        if (kind == FIN) st->tcp_fin++;
        if (kind == NULL_FLAGS) st->tcp_null++;
        if (kind == XMAS) st->tcp_xmas++;
        if (p->dst_port != 0) {
            size_t b = port_hash(p->dst_port);
            if (!bitset_get(st->port_bits, b)) {
                bitset_set(st->port_bits, b);
                st->unique_ports++;
            }
            st->last_port = p->dst_port;
        }
        st->last_flags = p->tcp_flags;
    } else if (p->proto == PROTO_UDP) {
        st->udp_pkt++;
        if (p->dst_port != 0) {
            size_t b = port_hash(p->dst_port);
            if (!bitset_get(st->port_bits, b)) {
                bitset_set(st->port_bits, b);
                st->unique_ports++;
            }
            st->last_port = p->dst_port;
        }
    } else if (p->proto == PROTO_ICMP) {
        st->icmp_pkt++;
    }

    pthread_mutex_unlock(&s->mu);
}

static pattern_t strongest(const scan_state_t *st) {
    pattern_t best = SYN;
    for (int k = 1; k < PATTERNS; k++)
        if (st->counts[k] > st->counts[best]) best = (pattern_t)k;
    return best;
}

static void derive_scan_type(const scan_state_t *st, char *out, size_t size) {
    pattern_t k = strongest(st);
    snprintf(out, size, "%s", st->counts[k] ? labels[k] : "Traffic");
}

static risk_level_t derive_risk(const scan_state_t *st, log_level_t lvl) {
    pattern_t k = strongest(st);
    unsigned threshold = lvl == LOG_HIGH ? 30 : lvl == LOG_MEDIUM ? 12 : 6;
    // ACK and FIN/ACK are also ordinary TCP traffic.
    if (k == ACK || k == MAIMON || k == UDP) threshold *= 2;
    if (st->counts[k] < threshold) return RISK_LOW;
    return k == ACK || k == MAIMON || k == UDP ? RISK_MEDIUM : RISK_HIGH;
}

void scanner_expire(scanner_t* s, time_t now, int timeout_sec, scan_done_cb cb, void* user) {
    if (!s) return;
    pthread_mutex_lock(&s->mu);
    log_level_t lvl = s->lvl;
    traffic_tick(&s->traffic, now, cb, user);

    for (size_t i=0;i<MAX_ACTIVE;i++) {
        scan_state_t* st = &s->st[i];
        if (!st->used) continue;
        // Reduce the "time to log" for HIGH/CRITICAL sessions:
        // - The UI can classify a session as HIGH immediately while it's still active.
        // - The historical panels (Ultimi IP / Log eventi) are updated only when we emit.
        // Waiting the full timeout (default 10s) feels like "lag".
        //
        // So we use a shorter inactivity window for HIGH/CRITICAL before emitting.
        const risk_level_t risk_now_peek = derive_risk(st, lvl);
        int eff_timeout = timeout_sec;
        if ((risk_now_peek == RISK_HIGH || risk_now_peek == RISK_CRITICAL) && eff_timeout > 2) {
            eff_timeout = 2;
        }
        if (now - st->last_ts < eff_timeout && now - st->first_ts < 60) continue;

        const risk_level_t risk_now = risk_now_peek;
        const bool emit = risk_now >= RISK_MEDIUM;

        if (cb && emit) {
            scan_event_t ev;
            memset(&ev, 0, sizeof(ev));
            snprintf(ev.ip, sizeof(ev.ip), "%s", st->ip);
            struct in_addr target = {.s_addr = htonl(st->target)};
            inet_ntop(AF_INET, &target, ev.destination_ip, sizeof(ev.destination_ip));
            ev.start_ts = st->first_ts;
            ev.end_ts = st->last_ts;
            ev.ports_unique = (int)st->unique_ports;
            ev.packets = (int)st->pkt_count;
            derive_scan_type(st, ev.scan_type, sizeof(ev.scan_type));
            ev.risk = risk_now;
            snprintf(ev.evidence, sizeof(ev.evidence), "%u porte distinte verso %u.%u.%u.%u",
                     st->counts[strongest(st)], st->target >> 24, (st->target >> 16) & 255,
                     (st->target >> 8) & 255, st->target & 255);
            cb(&ev, user);
        }

        // free slot
        st->used = false;
    }

    pthread_mutex_unlock(&s->mu);
}

size_t scanner_active_snapshot(scanner_t* s, scan_event_t* out, size_t max_out) {
    if (!s || !out || max_out == 0) return 0;
    pthread_mutex_lock(&s->mu);
    size_t n = 0;
    for (size_t i=0;i<MAX_ACTIVE && n<max_out;i++) {
        scan_state_t* st = &s->st[i];
        if (!st->used) continue;
        scan_event_t ev;
        memset(&ev, 0, sizeof(ev));
        snprintf(ev.ip, sizeof(ev.ip), "%s", st->ip);
        ev.start_ts = st->first_ts;
        ev.end_ts = st->last_ts;
        ev.ports_unique = (int)st->unique_ports;
        ev.packets = (int)st->pkt_count;
        derive_scan_type(st, ev.scan_type, sizeof(ev.scan_type));
        ev.risk = derive_risk(st, s->lvl);
        out[n++] = ev;
    }
    pthread_mutex_unlock(&s->mu);
    return n;
}

size_t scanner_ddos_snapshot(scanner_t* s, ddos_stat_t* out, size_t max_out) {
    if (!s || !out || max_out == 0) return 0;
    pthread_mutex_lock(&s->mu);
    size_t n = 0;
    for (size_t i=0;i<MAX_ACTIVE && n<max_out;i++) {
        scan_state_t* st = &s->st[i];
        if (!st->used) continue;
        ddos_stat_t d;
        memset(&d, 0, sizeof(d));
        snprintf(d.ip, sizeof(d.ip), "%s", st->ip);
        d.first_ts = st->first_ts;
        d.last_ts = st->last_ts;
        d.pkt_count = st->pkt_count;
        d.tcp_syn = st->tcp_syn;
        d.tcp_ack = st->tcp_ack;
        d.udp_pkt = st->udp_pkt;
        d.icmp_pkt = st->icmp_pkt;
        d.unique_ports = st->unique_ports;
        out[n++] = d;
    }
    pthread_mutex_unlock(&s->mu);
    return n;
}
