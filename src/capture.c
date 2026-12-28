// _DEFAULT_SOURCE is passed via CFLAGS (see Makefile). Keeping it out of the
// source avoids "redefined" warnings when building.
#include "capture.h"

// libpcap headers on Debian/glibc expect BSD typedefs (u_int, u_char, ...)
// which are provided via <sys/types.h> when _DEFAULT_SOURCE is enabled.
#include <sys/types.h>
#if __has_include(<pcap/pcap.h>)
#  include <pcap/pcap.h>
#elif __has_include(<pcap.h>)
#  include <pcap.h>
#else
#  error "libpcap headers not found (install libpcap-dev)"
#endif
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>

struct capture {
    pcap_t* handle;
    pthread_t th;
    scanner_t* scanner;
    int datalink;
    volatile bool running;
    volatile bool paused;
    volatile bool monitor_private;
    volatile bool monitor_public;
};

static char g_capture_last_error[PCAP_ERRBUF_SIZE];

static bool decode_ethernet_ipv4(const u_char* bytes, unsigned caplen,
                                 const u_char** ipbuf_out, int* iplen_out) {
    if (!bytes || !ipbuf_out || !iplen_out) return false;
    if (caplen < 14) return false;

    unsigned offset = 14;
    uint16_t ethertype = 0;
    memcpy(&ethertype, bytes + 12, 2);
    ethertype = ntohs(ethertype);

    // Unwrap up to two stacked VLAN tags (802.1Q / 802.1ad).
    for (int i = 0; i < 2; i++) {
        if (ethertype != 0x8100 && ethertype != 0x88A8) break;
        if (caplen < offset + 4) return false;
        memcpy(&ethertype, bytes + offset + 2, 2);
        ethertype = ntohs(ethertype);
        offset += 4;
    }

    if (ethertype == 0x0800) {
        if (caplen < offset) return false;
        *ipbuf_out = bytes + offset;
        *iplen_out = (int)caplen - (int)offset;
        return true;
    }

    // PPPoE session traffic can carry IPv4 over Ethernet on WAN links.
    if (ethertype == 0x8864) {
        if (caplen < offset + 8) return false;
        uint16_t ppp_proto = 0;
        memcpy(&ppp_proto, bytes + offset + 6, 2);
        ppp_proto = ntohs(ppp_proto);
        if (ppp_proto != 0x0021) return false; // IPv4

        offset += 8;
        if (caplen < offset) return false;
        *ipbuf_out = bytes + offset;
        *iplen_out = (int)caplen - (int)offset;
        return true;
    }

    return false;
}

static bool is_private_ipv4_str(const char* ip) {
    struct in_addr a;
    if (inet_pton(AF_INET, ip, &a) != 1) return false;
    uint32_t v = ntohl(a.s_addr);

    // 10.0.0.0/8
    if ((v & 0xFF000000u) == 0x0A000000u) return true;
    // 172.16.0.0/12
    if ((v & 0xFFF00000u) == 0xAC100000u) return true;
    // 192.168.0.0/16
    if ((v & 0xFFFF0000u) == 0xC0A80000u) return true;
    // 127.0.0.0/8 (loopback)
    if ((v & 0xFF000000u) == 0x7F000000u) return true;
    // 169.254.0.0/16 (link-local)
    if ((v & 0xFFFF0000u) == 0xA9FE0000u) return true;
    // 100.64.0.0/10 (CGNAT)
    if ((v & 0xFFC00000u) == 0x64400000u) return true;

    return false;
}

static void handle_pkt(u_char* user, const struct pcap_pkthdr* h, const u_char* bytes) {
    struct capture* cap = (struct capture*)user;
    if (!cap->running || cap->paused) return;
    if (!bytes) return;

    const u_char* ipbuf = NULL;
    int iplen = 0;

    switch (cap->datalink) {
        case DLT_EN10MB: {
            if (!decode_ethernet_ipv4(bytes, h->caplen, &ipbuf, &iplen)) return;
            break;
        }
#ifdef DLT_LINUX_SLL
        case DLT_LINUX_SLL: {
            const int sll_hlen = 16;
            if (h->caplen < (unsigned)sll_hlen) return;

            uint16_t proto;
            memcpy(&proto, bytes + 14, 2);
            proto = ntohs(proto);
            if (proto != 0x0800) return;

            ipbuf = bytes + sll_hlen;
            iplen = (int)h->caplen - sll_hlen;
            break;
        }
#endif
#ifdef DLT_LINUX_SLL2
        case DLT_LINUX_SLL2: {
            const int sll2_hlen = 20;
            if (h->caplen < (unsigned)sll2_hlen) return;

            uint16_t proto;
            memcpy(&proto, bytes, 2);
            proto = ntohs(proto);
            if (proto != 0x0800) return;

            ipbuf = bytes + sll2_hlen;
            iplen = (int)h->caplen - sll2_hlen;
            break;
        }
#endif
#ifdef DLT_NULL
        case DLT_NULL:
#endif
#ifdef DLT_LOOP
        case DLT_LOOP:
#endif
        {
            const int loop_hlen = 4;
            if (h->caplen < (unsigned)loop_hlen) return;

            uint32_t family = 0;
            memcpy(&family, bytes, sizeof(family));
            if (family != AF_INET) return;

            ipbuf = bytes + loop_hlen;
            iplen = (int)h->caplen - loop_hlen;
            break;
        }
#ifdef DLT_RAW
        case DLT_RAW:
            ipbuf = bytes;
            iplen = (int)h->caplen;
            break;
#endif
        default:
            return;
    }

    if (!ipbuf) return;
    if (iplen < (int)sizeof(struct ip)) return;

    const struct ip* iph = (const struct ip*)ipbuf;
    int ihl = iph->ip_hl * 4;
    if (ihl < 20 || iplen < ihl) return;

    int wire_len = ntohs(iph->ip_len);
    if (iph->ip_v != 4 || wire_len < ihl || (ntohs(iph->ip_off) & IP_OFFMASK)) return;
    if (iplen > wire_len) iplen = wire_len;
    char src[64];
    inet_ntop(AF_INET, &iph->ip_src, src, sizeof(src));

    bool is_priv = is_private_ipv4_str(src);
    if (is_priv) {
        if (!cap->monitor_private) return;
    } else {
        if (!cap->monitor_public) return;
    }

    pkt_sig_t sig;
    memset(&sig, 0, sizeof(sig));
    snprintf(sig.src_ip, sizeof(sig.src_ip), "%s", src);
    sig.ts = time(NULL);
    sig.source = ntohl(iph->ip_src.s_addr);
    sig.destination = ntohl(iph->ip_dst.s_addr);

    const u_char* l4 = ipbuf + ihl;
    int l4len = iplen - ihl;

    if (iph->ip_p == IPPROTO_TCP) {
        if (l4len < (int)sizeof(struct tcphdr)) return;
        const struct tcphdr* tcph = (const struct tcphdr*)l4;
        int header = tcph->th_off * 4;
        if (header < 20 || l4len < header) return;
        sig.payload_bytes = wire_len - ihl - header;
        sig.proto = PROTO_TCP;
        sig.src_port = ntohs(tcph->th_sport);
        sig.dst_port = ntohs(tcph->th_dport);
        sig.tcp_flags = tcph->th_flags;
    } else if (iph->ip_p == IPPROTO_UDP) {
        if (l4len < (int)sizeof(struct udphdr)) return;
        const struct udphdr* udph = (const struct udphdr*)l4;
        int length = ntohs(udph->uh_ulen);
        if (length < 8 || length > wire_len - ihl) return;
        sig.payload_bytes = length - 8;
        sig.proto = PROTO_UDP;
        sig.src_port = ntohs(udph->uh_sport);
        sig.dst_port = ntohs(udph->uh_dport);
    } else if (iph->ip_p == IPPROTO_ICMP) {
        sig.proto = PROTO_ICMP;
        sig.dst_port = 0;
    } else {
        return;
    }

    scanner_ingest(cap->scanner, &sig);
}

static void* cap_thread(void* arg) {
    struct capture* cap = (struct capture*)arg;
    while (cap->running) {
        int r = pcap_dispatch(cap->handle, 50, handle_pkt, (u_char*)cap);
        if (r == -1) {
            break;
        }
        // short sleep-ish: pcap has timeout, dispatch returns periodically.
    }
    return NULL;
}

capture_t* capture_start(const char* ifname, scanner_t* scanner) {
    if (!ifname || !scanner) return NULL;

    char errbuf[PCAP_ERRBUF_SIZE];
    memset(errbuf, 0, sizeof(errbuf));
    memset(g_capture_last_error, 0, sizeof(g_capture_last_error));

    pcap_t* h = pcap_open_live(ifname, 65535, 1, 250, errbuf);
    if (!h) {
        snprintf(g_capture_last_error, sizeof(g_capture_last_error), "%s", errbuf[0] ? errbuf : "pcap_open_live failed");
        return NULL;
    }

    int datalink = pcap_datalink(h);
    switch (datalink) {
        case DLT_EN10MB:
#ifdef DLT_LINUX_SLL
        case DLT_LINUX_SLL:
#endif
#ifdef DLT_LINUX_SLL2
        case DLT_LINUX_SLL2:
#endif
#ifdef DLT_NULL
        case DLT_NULL:
#endif
#ifdef DLT_LOOP
        case DLT_LOOP:
#endif
#ifdef DLT_RAW
        case DLT_RAW:
#endif
            break;
        default:
            snprintf(g_capture_last_error, sizeof(g_capture_last_error),
                     "unsupported datalink type %d on interface %s", datalink, ifname);
            pcap_close(h);
            return NULL;
    }

    // filter: only incoming packets not from our host is hard w/out ip; keep simple
    struct bpf_program fp;
    if (pcap_compile(h, &fp, "tcp or udp or icmp", 1, PCAP_NETMASK_UNKNOWN) == 0) {
        pcap_setfilter(h, &fp);
        pcap_freecode(&fp);
    }

    struct capture* cap = (struct capture*)calloc(1, sizeof(struct capture));
    if (!cap) { pcap_close(h); return NULL; }
    cap->handle = h;
    cap->scanner = scanner;
    cap->datalink = datalink;
    cap->running = true;
    cap->paused = false;
    cap->monitor_private = true;
    cap->monitor_public = true;

    if (pthread_create(&cap->th, NULL, cap_thread, cap) != 0) {
        pcap_close(h);
        free(cap);
        return NULL;
    }
    return cap;
}

const char* capture_last_error(void) {
    return g_capture_last_error[0] ? g_capture_last_error : "unknown capture error";
}

void capture_set_paused(capture_t* cap, bool paused) {
    if (!cap) return;
    cap->paused = paused;
}

void capture_set_monitor_private(capture_t* cap, bool enabled) {
    if (!cap) return;
    cap->monitor_private = enabled;
}

void capture_set_monitor_public(capture_t* cap, bool enabled) {
    if (!cap) return;
    cap->monitor_public = enabled;
}

void capture_stop(capture_t* cap) {
    if (!cap) return;
    cap->running = false;
    pcap_breakloop(cap->handle);
    pthread_join(cap->th, NULL);
    pcap_close(cap->handle);
    free(cap);
}
