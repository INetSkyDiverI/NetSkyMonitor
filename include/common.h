#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <time.h>
#include <ctype.h>
#include <string.h>

#define NSM_VERSION "2.10.0"

typedef enum {
    // Logging / detection profile:
    //   LOW    = più sensibile (più falsi positivi possibili)
    //   MEDIUM = bilanciato
    //   HIGH   = più conservativo (meno falsi positivi)
    LOG_LOW = 0,
    LOG_MEDIUM = 1,
    LOG_HIGH = 2
} log_level_t;

typedef enum {
    RISK_LOW = 0,
    RISK_MEDIUM = 1,
    RISK_HIGH = 2,
    RISK_CRITICAL = 3
} risk_level_t;

// Risk filter bitmask (multi-select)
// NOTE: This is used for both UI filtering and (optionally) logger storage filtering.
typedef enum {
    RISK_MASK_CRITICAL = 1 << 0,
    RISK_MASK_HIGH     = 1 << 1,
    RISK_MASK_MEDIUM   = 1 << 2,
    RISK_MASK_LOW      = 1 << 3,
    RISK_MASK_ALL      = 0x0F
} risk_mask_t;

// Event-type filter bitmask (multi-select) for UI/views.
// NOTE: This is a best-effort categorization based on scan_type strings.
typedef enum {
    EVT_MASK_SCAN            = 1 << 0,
    EVT_MASK_DDOS            = 1 << 1,
    EVT_MASK_HTTP_FLOOD      = 1 << 2,
    EVT_MASK_WEB_SHELL       = 1 << 3,
    EVT_MASK_BRUTE_WEB_LOGIN = 1 << 4,
    EVT_MASK_SSH_BRUTEFORCE  = 1 << 5,
    // Generic web app attacks (SQLi/XSS/SSRF/probes, etc.) from classifier rules.
    EVT_MASK_WEB_ATTACK      = 1 << 6,
    EVT_MASK_ALL             = 0x7F
} event_type_mask_t;

static inline int nsm_contains_ci(const char* haystack, const char* needle) {
    if (!haystack || !needle || !needle[0]) return 0;
    size_t nlen = strlen(needle);
    for (const char* h = haystack; *h; h++) {
        size_t i = 0;
        while (i < nlen && h[i] && (char)tolower((unsigned char)h[i]) == (char)tolower((unsigned char)needle[i])) i++;
        if (i == nlen) return 1;
    }
    return 0;
}

// Infer an event-type category mask from scan_type string.
// If no specific category matches, we treat it as a generic scan/probe.
static inline uint8_t nsm_event_type_mask_from_scan_type(const char* scan_type) {
    if (!scan_type || !scan_type[0]) return EVT_MASK_SCAN;

    // More specific matches first.
    if (nsm_contains_ci(scan_type, "web shell") || nsm_contains_ci(scan_type, "webshell")) {
        return EVT_MASK_WEB_SHELL;
    }

    // Web app attacks (from classifier labels)
    if (strcmp(scan_type, "sqli_attempt") == 0 ||
        strcmp(scan_type, "xss_attempt") == 0 ||
        strcmp(scan_type, "ssrf_attempt") == 0 ||
        strcmp(scan_type, "sensitive_file_probe") == 0 ||
        strcmp(scan_type, "backup_file_probe") == 0 ||
        strcmp(scan_type, "wp_xmlrpc_probe") == 0 ||
        strcmp(scan_type, "wp_author_enum") == 0) {
        return EVT_MASK_WEB_ATTACK;
    }

    // HTTP L7 (special cases)
    if (strcmp(scan_type, "HTTP_DDOS_PATH") == 0 || strcmp(scan_type, "HTTP_SPIKE") == 0) {
        return EVT_MASK_HTTP_FLOOD;
    }

    // SSH brute force (auth.log / sshd)
    if (strcmp(scan_type, "SSH_SPRAY") == 0) {
        return EVT_MASK_SSH_BRUTEFORCE;
    }

    if (nsm_contains_ci(scan_type, "ssh") && (nsm_contains_ci(scan_type, "brute") || nsm_contains_ci(scan_type, "failed password") || nsm_contains_ci(scan_type, "invalid user"))) {
        return EVT_MASK_SSH_BRUTEFORCE;
    }
    if (nsm_contains_ci(scan_type, "brute") || nsm_contains_ci(scan_type, "web login") || nsm_contains_ci(scan_type, "login")) {
        return EVT_MASK_BRUTE_WEB_LOGIN;
    }
    // Layer-7 floods (HTTP)
    if (nsm_contains_ci(scan_type, "http") && (nsm_contains_ci(scan_type, "flood") || nsm_contains_ci(scan_type, "burst"))) {
        return EVT_MASK_HTTP_FLOOD;
    }
    // Network/transport floods (DDoS)
    if (nsm_contains_ci(scan_type, "ddos") || nsm_contains_ci(scan_type, "d-dos") ||
        nsm_contains_ci(scan_type, "dos")  || nsm_contains_ci(scan_type, "amplif") ||
        nsm_contains_ci(scan_type, "syn flood") || nsm_contains_ci(scan_type, "udp flood") ||
        nsm_contains_ci(scan_type, "icmp flood") || nsm_contains_ci(scan_type, "flood")) {
        // NOTE: "flood" alone is ambiguous; we still map it to DDoS (except the HTTP case handled above).
        return EVT_MASK_DDOS;
    }

    // Generic scanner/recon types.
    if (nsm_contains_ci(scan_type, "scan") || nsm_contains_ci(scan_type, "sweep") || nsm_contains_ci(scan_type, "probe")) {
        return EVT_MASK_SCAN;
    }

    return EVT_MASK_SCAN;
}

static inline uint8_t risk_level_to_mask(risk_level_t r) {
    switch (r) {
        case RISK_CRITICAL: return RISK_MASK_CRITICAL;
        case RISK_HIGH:     return RISK_MASK_HIGH;
        case RISK_MEDIUM:   return RISK_MASK_MEDIUM;
        case RISK_LOW:      return RISK_MASK_LOW;
        default:            return 0;
    }
}

static inline const char* risk_to_str(risk_level_t r) {
    switch (r) {
        case RISK_LOW: return "LOW";
        case RISK_MEDIUM: return "MEDIUM";
        case RISK_HIGH: return "HIGH";
        case RISK_CRITICAL: return "CRITICAL";
        default: return "?";
    }
}

static inline int risk_rank(risk_level_t r) { return (int)r; }

typedef struct {
    char ifname[64];
    char if_ip[64];
    char public_ip[64];
    bool geo_enabled;
    bool paused;
    bool sound;
    bool monitor_private; // monitor RFC1918/CGNAT/link-local sources
    bool monitor_public;  // monitor public (non-private) sources
    log_level_t log_level;

    // UI/view filter: which event categories are shown (default: ALL).
    uint8_t event_type_mask;

    // UI option: make the "Ultimi IP" panel include *live* active sessions
    // (from "Logging corrente"), so the left panel updates immediately
    // without waiting for session expiration/emit.
    bool realtime_latest_ips;

    // Optional Apache access.log tailing to detect HTTP Flood (works for HTTPS too).
    // If enabled and the access log is readable, NetSkyMonitor will emit events with
    // scan_type="HTTP_FLOOD" and an estimated risk level.
    bool apache_http_flood;
    char apache_access_log[256];

    // Optional SSH auth log tailing to detect brute force attempts.
    // If enabled and the auth log is readable, NetSkyMonitor will emit events with
    // scan_type="SSH_BRUTEFORCE" and an estimated risk level.
    bool ssh_bruteforce;
    char ssh_auth_log[256];
} app_options_t;

typedef struct {
    char ip[64];
    char hostname[256];
    char scan_type[64];
    char evidence[512];
    // Single observed IPv4 destination; empty for multi-target and log-only events.
    char destination_ip[16];
    char destination_city[128];
    char destination_country[128];
    double destination_latitude;
    double destination_longitude;
    unsigned destination_radius_km;
    unsigned accuracy_radius_km;

    // Optional HTTP metadata (best-effort).
    // For Apache HTTP Flood events, this may contain the most-hit URL/path
    // observed for the IP in the aggregation window.
    char http_path[256];

    // Optional SSH metadata (best-effort, from auth log parsing).
    // Only set for scan_type="SSH_BRUTEFORCE".
    char ssh_user[64];
    int ssh_failures;
    int ssh_success;

    // Local timestamps (epoch seconds)
    time_t start_ts;
    time_t end_ts;

    // Scan stats (best-effort, may be 0 if not available)
    int ports_unique;   // approximate number of unique destination ports
    int packets;        // total packets observed for the event

    risk_level_t risk;

    // Geo info (may be empty)
    char city[128];
    char country[128];
    double latitude;
    double longitude;
    bool has_geo;
} scan_event_t;
