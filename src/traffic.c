#include "traffic.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#define MIB (1024ULL * 1024)
#define WINDOW 60

// Addresses are in host byte order. Restrict internal hosts to RFC 1918.
static bool internal(uint32_t addr) {
    return addr >> 24 == 10 || addr >> 20 == 0xac1 || addr >> 16 == 0xc0a8;
}

static void format_ip(uint32_t addr, char *out) {
    struct in_addr ip = {.s_addr = htonl(addr)};
    inet_ntop(AF_INET, &ip, out, INET_ADDRSTRLEN);
}

static bool admin_port(uint16_t port) {
    return port == 22 || port == 445 || port == 3389 || port == 5985 || port == 5986;
}

static void record_peer(peer_window_t *w, const pkt_sig_t *p) {
    if (w->source != p->source && w->source && p->ts - w->start < WINDOW) return;
    if (w->source != p->source || p->ts - w->start >= WINDOW) {
        time_t last = w->source == p->source ? w->last_alert : 0;
        *w = (peer_window_t){.source=p->source, .start=p->ts, .last_alert=last};
    }
    if (w->count >= 32) return;
    for (unsigned i = 0; i < w->count; i++)
        if (w->peers[i] == p->destination) return;
    w->peers[w->count++] = p->destination;
}

void traffic_record(traffic_t *t, const pkt_sig_t *p) {
    if (!internal(p->source) || p->source == p->destination) return;
    unsigned slot = (p->source * 2654435761u) >> 22;
    if (internal(p->destination)) {
        if (p->proto == PROTO_TCP && (p->tcp_flags & 0x17) == 2 && admin_port(p->dst_port))
            record_peer(&t->internal[slot], p);
        return;
    }
    uint32_t dst = p->destination;
    if (dst >> 24 == 0 || dst >> 24 == 127 || dst >> 16 == 0xa9fe ||
        dst >> 22 == 0x191 || dst >> 24 >= 224 || !p->payload_bytes) return;
    outbound_t *b = &t->outbound[slot];
    if (b->source != p->source) {
        if (b->source && p->ts - b->start < 900) return;
        *b = (outbound_t){.source=p->source, .start=p->ts};
    }
    b->bytes += p->payload_bytes;
    if (p->payload_bytes > b->largest_bytes) {
        b->largest_bytes = p->payload_bytes;
        b->largest_peer = dst;
        b->port = p->dst_port;
    }
}

void traffic_tick(traffic_t *t, time_t now, scan_done_cb cb, void *user) {
    for (unsigned i = 0; i < 1024; i++) {
        peer_window_t *w = &t->internal[i];
        if (now - w->start <= WINDOW && w->count >= 8 && (!w->last_alert || now - w->last_alert >= 300) && cb) {
            scan_event_t ev = {.start_ts=w->start, .end_ts=now, .risk=RISK_HIGH};
            format_ip(w->source, ev.ip);
            strcpy(ev.scan_type, "LATERAL_SWEEP");
            size_t pos = snprintf(ev.evidence, sizeof(ev.evidence), "%u host interni su porte amministrative:", w->count);
            for (unsigned j = 0; j < w->count && pos + INET_ADDRSTRLEN < sizeof(ev.evidence); j++) {
                ev.evidence[pos++] = ' ';
                format_ip(w->peers[j], ev.evidence + pos);
                pos += strlen(ev.evidence + pos);
            }
            w->last_alert = now;
            cb(&ev, user);
        }
        outbound_t *b = &t->outbound[i];
        if (!b->source || now - b->start < WINDOW) continue;
        time_t elapsed = now - b->start;
        uint64_t volume = b->bytes * WINDOW / elapsed;
        bool spike = b->samples >= 6 && volume >= 100 * MIB && volume > 6 * b->typical;
        if (spike && cb && (!b->last_alert || now - b->last_alert >= 900)) {
            scan_event_t ev = {.start_ts=b->start, .end_ts=now, .risk=RISK_HIGH};
            char peer[INET_ADDRSTRLEN];
            format_ip(b->source, ev.ip);
            format_ip(b->largest_peer, peer);
            strcpy(ev.scan_type, "OUTBOUND_ANOMALY");
            snprintf(ev.evidence, sizeof(ev.evidence),
                     "%.1f MiB/min in uscita, media %.1f MiB/min, esempio %s:%u",
                     (double)volume / MIB, (double)b->typical / MIB, peer, b->port);
            b->last_alert = now;
            cb(&ev, user);
        }
        if (!spike && b->bytes) {
            b->typical = (b->typical * 7 + volume) / 8;
            if (!b->samples) b->typical = volume;
            if (b->samples < 6) b->samples++;
        }
        b->bytes = b->largest_bytes = 0;
        b->start = now;
    }
}
