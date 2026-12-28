#include "logger.h"
#include "util.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

#define RECENT_MAX 200
#define EVENTS_MAX 5000
#define LINE_MAX 512


typedef struct {
    uint8_t risk_mask; // single-level mask for fast filtering (RISK_MASK_*)
    uint8_t type_mask; // single-level mask for fast filtering (EVT_MASK_*)
    char line[LINE_MAX];
} event_entry_t;

struct logger {
    pthread_mutex_t mu;
    FILE* fp;
    char jsonl_path[256];
    bool filter_high;
    bool highrisk_only;
    uint8_t risk_mask; // bitmask (RISK_MASK_*), used for UI/view filtering only
    uint8_t type_mask; // bitmask (EVT_MASK_*), used for UI/view filtering only

    // Monotonic generations for UI invalidation (increment when buffers change).
    uint64_t recent_gen;
    uint64_t events_gen;

    // Cached totals for filtered views (throttled) to avoid scanning all EVENTS_MAX
    // on every UI refresh under heavy traffic.
    uint64_t total_calc_ms;
    uint16_t total_key_cached;
    size_t   total_cached;

    // Ring buffers (avoid O(n) memmove when full).
    size_t recent_head;   // next write position
    size_t recent_count;  // number of valid entries (<= RECENT_MAX)
    char recent[RECENT_MAX][LINE_MAX];
    uint64_t recent_ts[RECENT_MAX]; // seconds since epoch (end_ts) for windowed views
    uint8_t recent_type_mask[RECENT_MAX];

    size_t events_head;   // next write position
    size_t events_count;  // number of valid entries (<= EVENTS_MAX)
    event_entry_t events[EVENTS_MAX];

    // Fast-path alert tracking (most recent HIGH/CRITICAL).
    time_t last_high_ts;
    time_t last_critical_ts;
    char   last_high_line[LINE_MAX];
    char   last_critical_line[LINE_MAX];

    // JSONL buffering: reduce disk flush overhead under high traffic.
    uint32_t jsonl_flush_every;
    uint32_t jsonl_flush_count;
    uint64_t last_flush_ms;
};

static void json_escape(const char* in, char* out, size_t out_sz) {
    size_t j=0;
    for (size_t i=0; in && in[i] && j+2<out_sz; i++) {
        char c = in[i];
        if (c == '"' || c == '\\') {
            if (j+2>=out_sz) break;
            out[j++] = '\\';
            out[j++] = c;
        } else if ((unsigned char)c < 0x20) {
            // skip control chars
        } else {
            out[j++] = c;
        }
    }
    out[j] = '\0';
}

logger_t* logger_create(const char* jsonl_path) {
    logger_t* lg = (logger_t*)calloc(1, sizeof(logger_t));
    if (!lg) return NULL;
    pthread_mutex_init(&lg->mu, NULL);
    lg->filter_high = false;
    lg->highrisk_only = false;
    lg->risk_mask = RISK_MASK_ALL;
    lg->type_mask = EVT_MASK_ALL;

    lg->recent_gen = 1;
    lg->events_gen = 1;
    lg->total_calc_ms = 0;
    lg->total_key_cached = 0;
    lg->total_cached = 0;

    lg->jsonl_flush_every = 10;
    lg->jsonl_flush_count = 0;
    lg->last_flush_ms = 0;

    if (jsonl_path && jsonl_path[0]) {
        snprintf(lg->jsonl_path, sizeof(lg->jsonl_path), "%s", jsonl_path);
        lg->fp = fopen(jsonl_path, "a");
        if (lg->fp) {
            // Use a reasonably large buffer to reduce IO overhead.
            setvbuf(lg->fp, NULL, _IOFBF, 64 * 1024);
        }
    } else {
        lg->jsonl_path[0] = '\0';
    }
    return lg;
}

void logger_set_risk_mask(logger_t* lg, uint8_t mask) {
    if (!lg) return;
    if ((mask & RISK_MASK_ALL) == 0) mask = RISK_MASK_ALL;
    pthread_mutex_lock(&lg->mu);
    lg->risk_mask = (uint8_t)(mask & RISK_MASK_ALL);
    // Invalidate cached totals (mask changed).
    lg->total_calc_ms = 0;
    lg->total_key_cached = 0;
    // Keep legacy toggles coherent for old UI/behavior.
    bool is_hi = (lg->risk_mask == (RISK_MASK_HIGH | RISK_MASK_CRITICAL));
    lg->filter_high = is_hi;
    lg->highrisk_only = is_hi;
    pthread_mutex_unlock(&lg->mu);
}

void logger_set_type_mask(logger_t* lg, uint8_t mask) {
    if (!lg) return;
    if ((mask & EVT_MASK_ALL) == 0) mask = EVT_MASK_ALL;
    pthread_mutex_lock(&lg->mu);
    lg->type_mask = (uint8_t)(mask & EVT_MASK_ALL);
    // Invalidate cached totals (mask changed).
    lg->total_calc_ms = 0;
    lg->total_key_cached = 0;
    lg->events_gen++;
    pthread_mutex_unlock(&lg->mu);
}

uint8_t logger_get_type_mask(logger_t* lg) {
    if (!lg) return EVT_MASK_ALL;
    pthread_mutex_lock(&lg->mu);
    uint8_t v = lg->type_mask;
    pthread_mutex_unlock(&lg->mu);
    return v;
}

uint64_t logger_get_recent_gen(logger_t* lg) {
    if (!lg) return 0;
    pthread_mutex_lock(&lg->mu);
    uint64_t v = lg->recent_gen;
    pthread_mutex_unlock(&lg->mu);
    return v;
}

uint64_t logger_get_events_gen(logger_t* lg) {
    if (!lg) return 0;
    pthread_mutex_lock(&lg->mu);
    uint64_t v = lg->events_gen;
    pthread_mutex_unlock(&lg->mu);
    return v;
}


bool logger_get_recent_alert(logger_t* lg,
                            risk_level_t min_risk,
                            uint32_t within_seconds,
                            char* out_line,
                            size_t out_line_sz,
                            risk_level_t* out_risk,
                            time_t* out_ts) {
    if (!lg) return false;
    time_t now = time(NULL);

    pthread_mutex_lock(&lg->mu);

    risk_level_t best_risk = (risk_level_t)-1;
    time_t best_ts = 0;
    const char* best_line = NULL;

    if (min_risk <= RISK_CRITICAL && lg->last_critical_ts > best_ts) {
        best_ts = lg->last_critical_ts;
        best_risk = RISK_CRITICAL;
        best_line = lg->last_critical_line;
    }
    if (min_risk <= RISK_HIGH && lg->last_high_ts > best_ts) {
        best_ts = lg->last_high_ts;
        if (best_ts == lg->last_critical_ts) {
            best_risk = RISK_CRITICAL;
            best_line = lg->last_critical_line;
        } else {
            best_risk = RISK_HIGH;
            best_line = lg->last_high_line;
        }
    }

    bool ok = false;
    if (best_ts > 0 && (uint32_t)(now - best_ts) <= within_seconds) {
        ok = true;
        if (out_ts) *out_ts = best_ts;
        if (out_risk) *out_risk = best_risk;
        if (out_line && out_line_sz > 0) {
            snprintf(out_line, out_line_sz, "%s", best_line ? best_line : "");
        }
    }

    pthread_mutex_unlock(&lg->mu);
    return ok;
}

uint8_t logger_get_risk_mask(logger_t* lg) {
    if (!lg) return RISK_MASK_ALL;
    pthread_mutex_lock(&lg->mu);
    uint8_t v = lg->risk_mask;
    pthread_mutex_unlock(&lg->mu);
    return v;
}

const char* logger_get_jsonl_path(logger_t* lg) {
    if (!lg) return NULL;
    pthread_mutex_lock(&lg->mu);
    const char* p = (lg->jsonl_path[0] ? lg->jsonl_path : NULL);
    pthread_mutex_unlock(&lg->mu);
    return p;
}

void logger_destroy(logger_t* lg) {
    if (!lg) return;
    pthread_mutex_lock(&lg->mu);
    if (lg->fp) fclose(lg->fp);
    pthread_mutex_unlock(&lg->mu);
    pthread_mutex_destroy(&lg->mu);
    free(lg);
}

void logger_set_filter_high_risk(logger_t* lg, bool enabled) {
    if (!lg) return;
    // Legacy API: map to mask (HIGH+CRITICAL) or ALL.
    logger_set_risk_mask(lg, enabled ? (RISK_MASK_HIGH | RISK_MASK_CRITICAL) : RISK_MASK_ALL);
}

bool logger_get_filter_high_risk(logger_t* lg) {
    if (!lg) return false;
    pthread_mutex_lock(&lg->mu);
    bool v = lg->filter_high;
    pthread_mutex_unlock(&lg->mu);
    return v;
}

void logger_set_highrisk_only(logger_t* lg, bool enabled) {
    if (!lg) return;
    // Legacy API: map to mask (HIGH+CRITICAL) or ALL.
    logger_set_risk_mask(lg, enabled ? (RISK_MASK_HIGH | RISK_MASK_CRITICAL) : RISK_MASK_ALL);
}

bool logger_get_highrisk_only(logger_t* lg) {
    if (!lg) return false;
    pthread_mutex_lock(&lg->mu);
    bool v = lg->highrisk_only;
    pthread_mutex_unlock(&lg->mu);
    return v;
}

void logger_clear_events(logger_t* lg) {
    if (!lg) return;
    pthread_mutex_lock(&lg->mu);
    lg->events_count = 0;
    lg->events_head = 0;
    lg->events_gen++;
    lg->total_calc_ms = 0;
    lg->total_key_cached = 0;
    lg->total_cached = 0;
    pthread_mutex_unlock(&lg->mu);
}

void logger_clear_recent(logger_t* lg) {
    if (!lg) return;
    pthread_mutex_lock(&lg->mu);
    lg->recent_count = 0;
    lg->recent_head = 0;
    memset(lg->recent_ts, 0, sizeof(lg->recent_ts));
    memset(lg->recent_type_mask, 0, sizeof(lg->recent_type_mask));
    lg->recent_gen++;
    pthread_mutex_unlock(&lg->mu);
}

static void push_recent_line(logger_t* lg, uint64_t ts_sec, uint8_t ev_type_mask, const char* line) {
    snprintf(lg->recent[lg->recent_head], LINE_MAX, "%s", line);
    lg->recent_ts[lg->recent_head] = ts_sec;
    lg->recent_type_mask[lg->recent_head] = ev_type_mask;
    lg->recent_head = (lg->recent_head + 1) % RECENT_MAX;
    if (lg->recent_count < RECENT_MAX) lg->recent_count++;
}

static void push_event_entry(logger_t* lg, uint8_t ev_risk_mask, uint8_t ev_type_mask, const char* line) {
    lg->events[lg->events_head].risk_mask = ev_risk_mask;
    lg->events[lg->events_head].type_mask = ev_type_mask;
    snprintf(lg->events[lg->events_head].line, LINE_MAX, "%s", line);
    lg->events_head = (lg->events_head + 1) % EVENTS_MAX;
    if (lg->events_count < EVENTS_MAX) lg->events_count++;
}

static inline size_t events_oldest_index(const logger_t* lg) {
    // Index of the oldest entry in the ring buffer.
    return (lg->events_head + EVENTS_MAX - lg->events_count) % EVENTS_MAX;
}

static inline size_t recent_oldest_index(const logger_t* lg) {
    return (lg->recent_head + RECENT_MAX - lg->recent_count) % RECENT_MAX;
}

void logger_push_event(logger_t* lg, const scan_event_t* ev) {
    if (!lg || !ev) return;

    // IMPORTANT (behavior change requested):
    // The CLI monitoring selectors (RISK TYPE / ATTACK TYPE) must control
    // what gets *recorded*.
    // If the user selects e.g. CRITICAL+HIGH, we must NOT log MEDIUM/LOW
    // events to the JSONL and we must NOT store them in the in-memory buffers.

    char tstart[64], tend[64];
    fmt_local_time(ev->start_ts, tstart, sizeof(tstart));
    fmt_local_time(ev->end_ts, tend, sizeof(tend));

    char recent_line[LINE_MAX];
    snprintf(recent_line, sizeof(recent_line), "%s  %s  RISK:%s", tend, ev->ip, risk_to_str(ev->risk));

    char event_line[LINE_MAX];
    snprintf(event_line, sizeof(event_line), "[%s] %s  START %s  END %s  TYPE:%s  RISK:%s", tend, ev->ip, tstart, tend, ev->scan_type, risk_to_str(ev->risk));

    uint8_t ev_mask = risk_level_to_mask(ev->risk);
    uint8_t ev_type = nsm_event_type_mask_from_scan_type(ev->scan_type);

    pthread_mutex_lock(&lg->mu);

    // Apply the currently selected monitoring filters BEFORE storing/logging.
    const uint8_t risk_mask = lg->risk_mask;
    const uint8_t type_mask = lg->type_mask;

    // Keep medium observations in JSONL even with the default high-risk view.
    if (!(ev_mask & risk_mask) || !(ev_type & type_mask)) {
        if (ev->risk == RISK_MEDIUM) goto write_json;
        pthread_mutex_unlock(&lg->mu);
        return;
    }

    push_recent_line(lg, (uint64_t)ev->end_ts, ev_type, recent_line);
    push_event_entry(lg, ev_mask, ev_type, event_line);

// Update fast-path alert tracking for UI (most recent HIGH/CRITICAL).
if (ev->risk == RISK_CRITICAL) {
    lg->last_critical_ts = ev->end_ts;
    snprintf(lg->last_critical_line, sizeof(lg->last_critical_line), "%s", event_line);
    // CRITICAL is also HIGH-or-above, so update last_high as well.
    lg->last_high_ts = ev->end_ts;
    snprintf(lg->last_high_line, sizeof(lg->last_high_line), "%s", event_line);
} else if (ev->risk == RISK_HIGH) {
    lg->last_high_ts = ev->end_ts;
    snprintf(lg->last_high_line, sizeof(lg->last_high_line), "%s", event_line);
}

    // Mark buffers as changed.
    lg->recent_gen++;
    lg->events_gen++;
    // Keep totals cache but allow it to be recomputed lazily.

write_json:
    if (lg->fp) {
        // JSON Lines record
        char ip_e[128], host_e[512], type_e[128], path_e[512], city_e[256], country_e[256], ssh_user_e[128];
        char evidence[3073];
        json_escape(ev->evidence, evidence, sizeof(evidence));
        char destination_ip[32], destination_city[256], destination_country[256];
        json_escape(ev->destination_ip, destination_ip, sizeof(destination_ip));
        json_escape(ev->destination_city, destination_city, sizeof(destination_city));
        json_escape(ev->destination_country, destination_country, sizeof(destination_country));
        json_escape(ev->ip, ip_e, sizeof(ip_e));
        json_escape(ev->hostname, host_e, sizeof(host_e));
        json_escape(ev->scan_type, type_e, sizeof(type_e));
        json_escape(ev->http_path, path_e, sizeof(path_e));
        json_escape(ev->ssh_user, ssh_user_e, sizeof(ssh_user_e));
        json_escape(ev->city, city_e, sizeof(city_e));
        json_escape(ev->country, country_e, sizeof(country_e));

        // datetime fields: store both start/end in local string with tz
        char start_e[80], end_e[80];
        json_escape(tstart, start_e, sizeof(start_e));
        json_escape(tend, end_e, sizeof(end_e));

        fprintf(lg->fp,
            "{"
            "\"ip\":\"%s\","
            "\"destination_ip\":\"%s\","
            "\"destination_city\":\"%s\","
            "\"destination_country\":\"%s\","
            "\"destination_latitude\":%.6f,"
            "\"destination_longitude\":%.6f,"
            "\"destination_radius_km\":%u,"
            "\"accuracy_radius_km\":%u,"
            "\"evidence\":\"%s\","
            "\"hostname\":\"%s\","
            "\"scan_type\":\"%s\","
            "\"http_path\":\"%s\"," 
            "\"ssh_user\":\"%s\"," 
            "\"ssh_failures\":%d,"
            "\"ssh_success\":%d,"
            "\"start_time\":\"%s\","
            "\"end_time\":\"%s\","
            "\"ports_unique\":%d,"
            "\"packets\":%d,"
            "\"risk\":\"%s\","
            "\"city\":\"%s\","
            "\"country\":\"%s\","
            "\"latitude\":%.6f,"
            "\"longitude\":%.6f"
            "}\n",
            ip_e, destination_ip, destination_city, destination_country,
            ev->destination_latitude, ev->destination_longitude,
            ev->destination_radius_km, ev->accuracy_radius_km, evidence, host_e, type_e, path_e,
            ssh_user_e, ev->ssh_failures, ev->ssh_success,
            start_e, end_e, ev->ports_unique, ev->packets, risk_to_str(ev->risk), city_e, country_e,
            ev->has_geo ? ev->latitude : 0.0,
            ev->has_geo ? ev->longitude : 0.0
        );
        // Flush strategy (dashboard freshness vs IO cost):
        //  - ALWAYS flush immediately for HIGH/CRITICAL so the UI/web dashboard updates fast.
        //  - Otherwise flush every N records (batch) OR at least once per second.
        lg->jsonl_flush_count++;

        const uint64_t now_ms = monotonic_ms();
        const bool time_flush = (lg->last_flush_ms == 0) || (now_ms - lg->last_flush_ms >= 1000);
        const bool batch_flush = (lg->jsonl_flush_every && (lg->jsonl_flush_count % lg->jsonl_flush_every) == 0);
        const bool urgent_flush = (ev->risk == RISK_HIGH) || (ev->risk == RISK_CRITICAL);

        if (urgent_flush || batch_flush || time_flush) {
            fflush(lg->fp);
            lg->last_flush_ms = now_ms;
        }
    }

    pthread_mutex_unlock(&lg->mu);
}

size_t logger_recent_snapshot(logger_t* lg, char* out_lines, size_t line_len, size_t max_lines) {
    if (!lg || !out_lines || line_len == 0 || max_lines == 0) return 0;
    pthread_mutex_lock(&lg->mu);
    size_t n = lg->recent_count < max_lines ? lg->recent_count : max_lines;
    // Copy the last n items in chronological order.
    size_t oldest = recent_oldest_index(lg);
    size_t logical_start = (lg->recent_count > n) ? (lg->recent_count - n) : 0;
    for (size_t i=0;i<n;i++) {
        size_t logical_pos = logical_start + i;
        size_t phys = (oldest + logical_pos) % RECENT_MAX;
        snprintf(out_lines + i*line_len, line_len, "%s", lg->recent[phys]);
    }
    pthread_mutex_unlock(&lg->mu);
    return n;
}

static int risk_score_from_line(const char* line) {
    // recent lines are formatted as: "<time>  <ip>  RISK:<LEVEL>"
    if (!line) return 0;
    const char* p = strstr(line, "RISK:");
    if (!p) return 0;
    p += 5;
    while (*p == ' ' || *p == '\t') p++;
    if (strncmp(p, "CRITICAL", 8) == 0) return 4;
    if (strncmp(p, "HIGH", 4) == 0) return 3;
    if (strncmp(p, "MEDIUM", 6) == 0) return 2;
    if (strncmp(p, "LOW", 3) == 0) return 1;
    return 0;
}

static uint8_t risk_mask_from_line(const char* line) {
    if (!line) return 0;
    const char* p = strstr(line, "RISK:");
    if (!p) return 0;
    p += 5;
    while (*p == ' ' || *p == '\t') p++;
    if (strncmp(p, "CRITICAL", 8) == 0) return RISK_MASK_CRITICAL;
    if (strncmp(p, "HIGH", 4) == 0) return RISK_MASK_HIGH;
    if (strncmp(p, "MEDIUM", 6) == 0) return RISK_MASK_MEDIUM;
    if (strncmp(p, "LOW", 3) == 0) return RISK_MASK_LOW;
    return 0;
}

typedef struct {
    uint64_t ts;
    int risk_score;
    size_t phys;
} recent_pick_t;

static int cmp_recent_pick(const void* a, const void* b) {
    const recent_pick_t* x = (const recent_pick_t*)a;
    const recent_pick_t* y = (const recent_pick_t*)b;
    // Higher risk first, then newest.
    if (x->risk_score != y->risk_score) return (y->risk_score - x->risk_score);
    if (x->ts == y->ts) return 0;
    return (x->ts < y->ts) ? 1 : -1;
}

size_t logger_recent_snapshot_window(logger_t* lg,
                                    char* out_lines,
                                    size_t line_len,
                                    size_t max_lines,
                                    uint32_t window_seconds,
                                    bool prioritize_high) {
    if (!lg || !out_lines || line_len == 0 || max_lines == 0) return 0;
    if (window_seconds == 0) window_seconds = 300;

    uint64_t now_sec = (uint64_t)time(NULL);
    uint64_t cutoff = (now_sec > (uint64_t)window_seconds) ? (now_sec - (uint64_t)window_seconds) : 0;

    pthread_mutex_lock(&lg->mu);
    const uint8_t risk_mask = lg->risk_mask;
    const uint8_t type_mask = lg->type_mask;

    // Worst-case: we consider up to RECENT_MAX entries.
    recent_pick_t picks[RECENT_MAX];
    size_t np = 0;

    size_t cnt = lg->recent_count;
    size_t oldest = recent_oldest_index(lg);
    for (size_t logical_pos = 0; logical_pos < cnt; logical_pos++) {
        size_t phys = (oldest + logical_pos) % RECENT_MAX;
        uint64_t ts = lg->recent_ts[phys];
        if (ts < cutoff) continue;
        // Apply view filters (risk + type) if not ALL.
        if (type_mask != EVT_MASK_ALL && (lg->recent_type_mask[phys] & type_mask) == 0) continue;
        if (risk_mask != RISK_MASK_ALL && (risk_mask_from_line(lg->recent[phys]) & risk_mask) == 0) continue;
        if (np < RECENT_MAX) {
            picks[np].ts = ts;
            picks[np].risk_score = prioritize_high ? risk_score_from_line(lg->recent[phys]) : 0;
            picks[np].phys = phys;
            np++;
        }
    }

    // If nothing matched the current view filters, return 0.
    // This keeps F5 "ATTACK TYPE" (and F4 risk) behavior strict: if the user
    // selects only SCAN, we must NOT show DDoS entries as a fallback.
    if (np == 0) {
        pthread_mutex_unlock(&lg->mu);
        return 0;
    }

    if (prioritize_high) {
        qsort(picks, np, sizeof(picks[0]), cmp_recent_pick);
    } else {
        // Default: newest first
        qsort(picks, np, sizeof(picks[0]), cmp_recent_pick);
    }

    size_t out_n = (np < max_lines) ? np : max_lines;
    for (size_t i=0;i<out_n;i++) {
        snprintf(out_lines + i*line_len, line_len, "%s", lg->recent[picks[i].phys]);
    }

    pthread_mutex_unlock(&lg->mu);
    return out_n;
}

size_t logger_recent_count_window(logger_t* lg, uint32_t window_seconds) {
    if (!lg) return 0;
    if (window_seconds == 0) window_seconds = 300;

    uint64_t now_sec = (uint64_t)time(NULL);
    uint64_t cutoff = (now_sec > (uint64_t)window_seconds) ? (now_sec - (uint64_t)window_seconds) : 0;

    size_t count = 0;

    pthread_mutex_lock(&lg->mu);
    const uint8_t risk_mask = lg->risk_mask;
    const uint8_t type_mask = lg->type_mask;

    size_t cnt = lg->recent_count;
    size_t oldest = recent_oldest_index(lg);
    for (size_t logical_pos = 0; logical_pos < cnt; logical_pos++) {
        size_t phys = (oldest + logical_pos) % RECENT_MAX;
        uint64_t ts = lg->recent_ts[phys];
        if (ts < cutoff) continue;
        if (type_mask != EVT_MASK_ALL && (lg->recent_type_mask[phys] & type_mask) == 0) continue;
        if (risk_mask != RISK_MASK_ALL && (risk_mask_from_line(lg->recent[phys]) & risk_mask) == 0) continue;
        count++;
    }

    pthread_mutex_unlock(&lg->mu);
    return count;
}

void logger_recent_type_counts_window(logger_t* lg, uint32_t window_seconds, size_t* out_counts, size_t out_counts_len) {
    if (!lg || !out_counts || out_counts_len < 7) return;
    if (window_seconds == 0) window_seconds = 60;

    for (size_t i=0;i<out_counts_len;i++) out_counts[i] = 0;

    uint64_t now_sec = (uint64_t)time(NULL);
    uint64_t cutoff = (now_sec > (uint64_t)window_seconds) ? (now_sec - (uint64_t)window_seconds) : 0;

    pthread_mutex_lock(&lg->mu);
    const uint8_t risk_mask = lg->risk_mask;

    size_t cnt = lg->recent_count;
    size_t oldest = recent_oldest_index(lg);
    for (size_t logical_pos = 0; logical_pos < cnt; logical_pos++) {
        size_t phys = (oldest + logical_pos) % RECENT_MAX;
        uint64_t ts = lg->recent_ts[phys];
        if (ts < cutoff) continue;

        if (risk_mask != RISK_MASK_ALL && (risk_mask_from_line(lg->recent[phys]) & risk_mask) == 0) continue;

        uint8_t tm = lg->recent_type_mask[phys];
        if (tm & EVT_MASK_SCAN)            out_counts[0]++;
        else if (tm & EVT_MASK_DDOS)       out_counts[1]++;
        else if (tm & EVT_MASK_HTTP_FLOOD) out_counts[2]++;
        else if (tm & EVT_MASK_WEB_SHELL)  out_counts[3]++;
        else if (tm & EVT_MASK_WEB_ATTACK) out_counts[4]++;
        else if (tm & EVT_MASK_BRUTE_WEB_LOGIN) out_counts[5]++;
        else if (tm & EVT_MASK_SSH_BRUTEFORCE)  out_counts[6]++;
        else out_counts[0]++; // fallback to SCAN
    }

    pthread_mutex_unlock(&lg->mu);
}

size_t logger_events_snapshot(logger_t* lg, char* out_lines, size_t line_len, size_t max_lines, size_t scroll, size_t* total_lines) {
    if (!lg || !out_lines || line_len == 0 || max_lines == 0) return 0;

    pthread_mutex_lock(&lg->mu);
    uint8_t risk_mask = lg->risk_mask;
    uint8_t type_mask = lg->type_mask;

    size_t cnt_all = lg->events_count;
    if (cnt_all == 0) {
        if (total_lines) *total_lines = 0;
        pthread_mutex_unlock(&lg->mu);
        return 0;
    }

    size_t oldest = events_oldest_index(lg);

    // Fast path: no filter.
    if (risk_mask == RISK_MASK_ALL && type_mask == EVT_MASK_ALL) {
        if (total_lines) *total_lines = cnt_all;

        if (scroll > cnt_all) scroll = cnt_all;
        size_t start = scroll;
        size_t remaining = (cnt_all > start) ? (cnt_all - start) : 0;
        size_t n = remaining < max_lines ? remaining : max_lines;

        for (size_t i=0;i<n;i++) {
            size_t logical_pos = start + i;
            size_t phys = (oldest + logical_pos) % EVENTS_MAX;
            snprintf(out_lines + i*line_len, line_len, "%s", lg->events[phys].line);
        }

        pthread_mutex_unlock(&lg->mu);
        return n;
    }

    // Filtered view.
    // IMPORTANT: don't build a full filtered index keyed on events_gen.
    // Under heavy traffic, events_gen changes every event and would force an O(EVENTS_MAX)
    // rebuild on every UI refresh. Instead, scan just enough to fill the requested window.

    // Total count is used only for the footer (scroll indicator). We throttle recomputation.
    uint64_t now_ms = monotonic_ms();
    uint16_t key = (uint16_t)((risk_mask << 8) | type_mask);
    bool have_total_cached = (lg->total_key_cached == key) && (lg->total_calc_ms != 0) && ((now_ms - lg->total_calc_ms) < 500);
    size_t total = have_total_cached ? lg->total_cached : 0;

    size_t matched = 0;
    size_t copied = 0;
    size_t need_until = scroll + max_lines;

    for (size_t logical_pos=0; logical_pos<cnt_all; logical_pos++) {
        size_t phys = (oldest + logical_pos) % EVENTS_MAX;
        if ((lg->events[phys].risk_mask & risk_mask) == 0) continue;
        if (type_mask != EVT_MASK_ALL && (lg->events[phys].type_mask & type_mask) == 0) continue;

        // Count matches (for total) if cache is stale and caller wants total.
        if (!have_total_cached && total_lines) total++;

        // Skip until we reach the requested scroll offset.
        if (matched >= scroll && copied < max_lines) {
            // copy line
            char* dst = out_lines + copied * line_len;
            strncpy(dst, lg->events[phys].line, line_len);
            dst[line_len - 1] = '\0';
            copied++;
        }

        matched++;

        // If total is cached (or not needed), we can stop once the requested window is filled.
        if (copied >= max_lines && (have_total_cached || !total_lines) && matched >= need_until) {
            break;
        }
    }

    // Clamp scroll to available matches (best-effort; if total is cached, use it).
    size_t cnt_matches = have_total_cached ? lg->total_cached : (total_lines ? total : matched);
    if (scroll > cnt_matches) scroll = cnt_matches;

    if (total_lines) {
        if (!have_total_cached) {
            lg->total_cached = total;
            lg->total_key_cached = key;
            lg->total_calc_ms = now_ms;
            *total_lines = total;
        } else {
            *total_lines = lg->total_cached;
        }
    }

    // If scroll was beyond range, the caller will likely bump back on next keypress.
    // We still return what we could copy.

    size_t n = copied;

    pthread_mutex_unlock(&lg->mu);
    return n;
}
