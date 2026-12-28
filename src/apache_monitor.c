#include "apache_monitor.h"

#include "logger.h"
#include "util.h"
#include "geo.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define APACHE_IP_MAX 64
#define APACHE_PATH_MAX 256
#define APACHE_PATH_SLOTS 8

#define APACHE_GPATH_SLOTS 2048
#define APACHE_GPATH_IP_SLOTS 32

typedef struct {
    char ip[APACHE_IP_MAX];
    time_t last_seen;
} ip_seen_t;

typedef struct {
    char path[APACHE_PATH_MAX];
    uint32_t count;
    ip_seen_t ips[APACHE_GPATH_IP_SLOTS];
    uint16_t ip_used;
    time_t last_seen;
    bool used;
} gpath_bucket_t;


typedef struct {
    char path[APACHE_PATH_MAX];
    uint32_t count;
} path_count_t;

typedef struct {
    char ip[APACHE_IP_MAX];
    uint32_t count;
    uint32_t c4xx;
    uint32_t c5xx;
    path_count_t paths[APACHE_PATH_SLOTS];

    // Web Shell heuristics (best-effort, derived from Apache access.log request lines).
    // This detects common webshell/backdoor access patterns (e.g. wso/c99/r57, cmd=, base64, uploads/*.php).
    uint32_t ws_count;
    uint32_t ws_score;
    char ws_last_path[APACHE_PATH_MAX];
    time_t ws_window_start;
    time_t ws_last_seen;
    time_t sensitive_start;
    time_t sensitive_alert;
    unsigned sensitive_hits;
    bool possible_exposure;
    time_t ws_last_alert;

    time_t window_start;
    time_t last_seen;
    time_t last_alert;
    bool used;
} ip_bucket_t;

static void bucket_add_path(ip_bucket_t* b, const char* path) {
    if (!b || !path || !path[0]) return;
    // Find existing
    for (size_t i=0;i<APACHE_PATH_SLOTS;i++) {
        if (b->paths[i].path[0] && strcmp(b->paths[i].path, path) == 0) {
            b->paths[i].count++;
            return;
        }
    }
    // Put into an empty slot
    for (size_t i=0;i<APACHE_PATH_SLOTS;i++) {
        if (!b->paths[i].path[0]) {
            snprintf(b->paths[i].path, sizeof(b->paths[i].path), "%s", path);
            b->paths[i].count = 1;
            return;
        }
    }
    // Replace the smallest slot (bounded memory)
    size_t min_i = 0;
    uint32_t min_v = b->paths[0].count;
    for (size_t i=1;i<APACHE_PATH_SLOTS;i++) {
        if (b->paths[i].count < min_v) {
            min_v = b->paths[i].count;
            min_i = i;
        }
    }
    snprintf(b->paths[min_i].path, sizeof(b->paths[min_i].path), "%s", path);
    b->paths[min_i].count = 1;
}

static const char* bucket_top_path(const ip_bucket_t* b) {
    if (!b) return NULL;
    const char* best = NULL;
    uint32_t best_v = 0;
    for (size_t i=0;i<APACHE_PATH_SLOTS;i++) {
        if (!b->paths[i].path[0]) continue;
        if (b->paths[i].count > best_v) {
            best_v = b->paths[i].count;
            best = b->paths[i].path;
        }
    }
    return best;
}

typedef struct {
    apache_monitor_ctx_t ctx;
    FILE* fp;
    dev_t dev;
    ino_t ino;
    off_t last_pos;

    // Per-IP aggregation (existing)
    ip_bucket_t buckets[1024];

    // Global per-path aggregation (distributed flood)
    gpath_bucket_t gpaths[APACHE_GPATH_SLOTS];

    // Global RPS baseline (EWMA) + window counters
    uint32_t gcount;
    time_t gwindow_start;
    double ewma_rps;
    time_t last_spike_alert;
    time_t last_ddos_alert;

    time_t last_sweep;
} mon_state_t;


// --- Global distributed HTTP flood (per-path) + baseline spike detection ---

static void gpath_add_ip(gpath_bucket_t* b, const char* ip, time_t now) {
    if (!b || !ip || !ip[0]) return;
    // Refresh if already present
    for (size_t i=0;i<APACHE_GPATH_IP_SLOTS;i++) {
        if (b->ips[i].ip[0] && strcmp(b->ips[i].ip, ip) == 0) {
            b->ips[i].last_seen = now;
            return;
        }
    }
    // Put into empty slot
    for (size_t i=0;i<APACHE_GPATH_IP_SLOTS;i++) {
        if (!b->ips[i].ip[0]) {
            snprintf(b->ips[i].ip, sizeof(b->ips[i].ip), "%s", ip);
            b->ips[i].last_seen = now;
            b->ip_used++;
            return;
        }
    }
    // Replace oldest slot (bounded memory)
    size_t oldest_i = 0;
    time_t oldest_t = b->ips[0].last_seen;
    for (size_t i=1;i<APACHE_GPATH_IP_SLOTS;i++) {
        if (b->ips[i].last_seen < oldest_t) {
            oldest_t = b->ips[i].last_seen;
            oldest_i = i;
        }
    }
    snprintf(b->ips[oldest_i].ip, sizeof(b->ips[oldest_i].ip), "%s", ip);
    b->ips[oldest_i].last_seen = now;
}

static uint16_t gpath_unique_ip_count(const gpath_bucket_t* b, time_t cutoff) {
    if (!b) return 0;
    uint16_t c = 0;
    for (size_t i=0;i<APACHE_GPATH_IP_SLOTS;i++) {
        if (!b->ips[i].ip[0]) continue;
        if (b->ips[i].last_seen >= cutoff) c++;
    }
    return c;
}

static gpath_bucket_t* get_gpath_bucket(mon_state_t* st, const char* path, time_t now) {
    if (!st || !path || !path[0]) return NULL;
    unsigned h = 5381u;
    for (const unsigned char* p = (const unsigned char*)path; *p; p++) {
        h = ((h << 5) + h) + (unsigned)(*p);
    }
    size_t idx = (size_t)(h % (sizeof(st->gpaths)/sizeof(st->gpaths[0])));

    for (size_t i=0;i<sizeof(st->gpaths)/sizeof(st->gpaths[0]);i++) {
        size_t k = (idx + i) % (sizeof(st->gpaths)/sizeof(st->gpaths[0]));
        gpath_bucket_t* b = &st->gpaths[k];
        if (!b->used) {
            b->used = true;
            snprintf(b->path, sizeof(b->path), "%s", path);
            b->count = 0;
            memset(b->ips, 0, sizeof(b->ips));
            b->ip_used = 0;
            b->last_seen = now;
            return b;
        }
        if (strncmp(b->path, path, sizeof(b->path)) == 0) {
            b->last_seen = now;
            return b;
        }
    }
    // table full -> clobber
    gpath_bucket_t* b = &st->gpaths[idx];
    b->used = true;
    snprintf(b->path, sizeof(b->path), "%s", path);
    b->count = 0;
    memset(b->ips, 0, sizeof(b->ips));
    b->ip_used = 0;
    b->last_seen = now;
    return b;
}

static void dist_thresholds_for_level(log_level_t lvl, double* med_rps, double* hi_rps, double* crit_rps,
                                      uint16_t* med_ips, uint16_t* hi_ips, uint16_t* crit_ips) {
    // Total requests-per-second AND distinct-IP thresholds per path.
    switch (lvl) {
        case LOG_LOW:
            *med_rps = 40.0; *hi_rps = 80.0; *crit_rps = 150.0;
            *med_ips = 15;   *hi_ips = 30;   *crit_ips = 60;
            return;
        case LOG_MEDIUM:
            *med_rps = 60.0; *hi_rps = 120.0; *crit_rps = 220.0;
            *med_ips = 20;   *hi_ips = 40;    *crit_ips = 80;
            return;
        case LOG_HIGH:
        default:
            *med_rps = 80.0; *hi_rps = 150.0; *crit_rps = 300.0;
            *med_ips = 25;   *hi_ips = 60;    *crit_ips = 120;
            return;
    }
}

static risk_level_t risk_from_dist(log_level_t lvl, double rps, uint16_t uniq_ips) {
    double med_rps, hi_rps, crit_rps;
    uint16_t med_ips, hi_ips, crit_ips;
    dist_thresholds_for_level(lvl, &med_rps, &hi_rps, &crit_rps, &med_ips, &hi_ips, &crit_ips);

    if (rps >= crit_rps && uniq_ips >= crit_ips) return RISK_CRITICAL;
    if (rps >= hi_rps && uniq_ips >= hi_ips) return RISK_HIGH;
    if (rps >= med_rps && uniq_ips >= med_ips) return RISK_MEDIUM;
    return RISK_LOW;
}

static void emit_http_ddos_path(mon_state_t* st, const gpath_bucket_t* b, time_t now, time_t window_start,
                               risk_level_t risk, uint32_t total, uint16_t uniq_ips) {
    if (!st || !b || !st->ctx.logger || !st->ctx.opts) return;

    scan_event_t ev;
    memset(&ev, 0, sizeof(ev));
    snprintf(ev.ip, sizeof(ev.ip), "%s", "MULTI");
    snprintf(ev.hostname, sizeof(ev.hostname), "%s", "");
    snprintf(ev.scan_type, sizeof(ev.scan_type), "%s", "HTTP_DDOS_PATH");
    snprintf(ev.http_path, sizeof(ev.http_path), "%s", b->path);
    ev.start_ts = window_start;
    ev.end_ts = now;
    ev.ports_unique = (int)uniq_ips; // overload: number of distinct IPs (best-effort)
    ev.packets = (int)total;         // overload: number of requests
    ev.risk = risk;

    // No reverse DNS / Geo for MULTI
    logger_push_event(st->ctx.logger, &ev);

    if (st->ctx.opts->sound && (risk == RISK_HIGH || risk == RISK_CRITICAL)) {
        fputc('\a', stdout);
        fflush(stdout);
    }
}

static void emit_http_spike(mon_state_t* st, time_t now, time_t window_start, risk_level_t risk, uint32_t total) {
    if (!st || !st->ctx.logger || !st->ctx.opts) return;

    scan_event_t ev;
    memset(&ev, 0, sizeof(ev));
    snprintf(ev.ip, sizeof(ev.ip), "%s", "MULTI");
    snprintf(ev.hostname, sizeof(ev.hostname), "%s", "");
    snprintf(ev.scan_type, sizeof(ev.scan_type), "%s", "HTTP_SPIKE");
    snprintf(ev.http_path, sizeof(ev.http_path), "%s", "*");
    ev.start_ts = window_start;
    ev.end_ts = now;
    ev.ports_unique = 0;
    ev.packets = (int)total;
    ev.risk = risk;

    logger_push_event(st->ctx.logger, &ev);

    if (st->ctx.opts->sound && (risk == RISK_HIGH || risk == RISK_CRITICAL)) {
        fputc('\a', stdout);
        fflush(stdout);
    }
}


static int file_stat(const char* path, struct stat* st) {
    if (!path || !path[0]) return -1;
    if (stat(path, st) != 0) return -1;
    return 0;
}

static void open_log(mon_state_t* st) {
    if (!st || !st->ctx.opts) return;
    const char* path = st->ctx.opts->apache_access_log;
    if (!path || !path[0]) return;

    struct stat sb;
    if (file_stat(path, &sb) != 0) return;

    FILE* fp = fopen(path, "r");
    if (!fp) return;

    // Seek to end (tail -f behavior)
    fseeko(fp, 0, SEEK_END);
    st->last_pos = ftello(fp);
    st->fp = fp;
    st->dev = sb.st_dev;
    st->ino = sb.st_ino;
}

static void reopen_if_rotated(mon_state_t* st) {
    if (!st || !st->ctx.opts) return;
    const char* path = st->ctx.opts->apache_access_log;
    if (!path || !path[0]) return;

    struct stat sb;
    if (file_stat(path, &sb) != 0) return;

    if (!st->fp) {
        open_log(st);
        return;
    }

    // If inode/dev changed, log rotated.
    if (sb.st_dev != st->dev || sb.st_ino != st->ino) {
        fclose(st->fp);
        st->fp = NULL;
        open_log(st);
        return;
    }

    // If truncated, seek to end.
    if (sb.st_size < st->last_pos) {
        fseeko(st->fp, 0, SEEK_END);
        st->last_pos = ftello(st->fp);
    }
}

static ip_bucket_t* get_bucket(mon_state_t* st, const char* ip, time_t now) {
    if (!st || !ip || !ip[0]) return NULL;
    // Simple hash: djb2-ish
    unsigned h = 5381u;
    for (const unsigned char* p = (const unsigned char*)ip; *p; p++) {
        h = ((h << 5) + h) + (unsigned)(*p);
    }
    size_t idx = (size_t)(h % (sizeof(st->buckets)/sizeof(st->buckets[0])));

    // Linear probe up to table size.
    for (size_t i=0;i<sizeof(st->buckets)/sizeof(st->buckets[0]);i++) {
        size_t k = (idx + i) % (sizeof(st->buckets)/sizeof(st->buckets[0]));
        ip_bucket_t* b = &st->buckets[k];
        if (!b->used) {
            memset(b, 0, sizeof(*b));
            b->used = true;
            snprintf(b->ip, sizeof(b->ip), "%s", ip);
            b->count = b->c4xx = b->c5xx = 0;
            memset(b->paths, 0, sizeof(b->paths));

            b->ws_count = 0;
            b->ws_score = 0;
            b->ws_last_path[0] = '\0';
            b->ws_window_start = now;
            b->ws_last_seen = now;
            b->ws_last_alert = 0;

            b->window_start = now;
            b->last_seen = now;
            b->last_alert = 0;
            return b;
        }
        if (strncmp(b->ip, ip, sizeof(b->ip)) == 0) {
            return b;
        }
    }
    // Table full: fallback to first slot
    ip_bucket_t* b = &st->buckets[idx];
    memset(b, 0, sizeof(*b));
    snprintf(b->ip, sizeof(b->ip), "%s", ip);
    b->used = true;
    b->count = b->c4xx = b->c5xx = 0;
    memset(b->paths, 0, sizeof(b->paths));

    b->ws_count = 0;
    b->ws_score = 0;
    b->ws_last_path[0] = '\0';
    b->ws_window_start = now;
    b->ws_last_seen = now;
    b->ws_last_alert = 0;

    b->window_start = now;
    b->last_seen = now;
    b->last_alert = 0;
    return b;
}

static void thresholds_for_level(log_level_t lvl, double* med, double* hi, double* crit) {
    // Requests-per-second thresholds.
    switch (lvl) {
        case LOG_LOW:
            *med = 10.0;
            *hi = 40.0;
            *crit = 80.0;
            return;
        case LOG_MEDIUM:
            *med = 20.0;
            *hi = 60.0;
            *crit = 120.0;
            return;
        case LOG_HIGH:
        default:
            *med = 30.0;
            *hi = 80.0;
            *crit = 150.0;
            return;
    }
}

static risk_level_t risk_from_stats(log_level_t lvl, double rps, double err_ratio) {
    double med, hi, crit;
    thresholds_for_level(lvl, &med, &hi, &crit);

    // Base on rps...
    risk_level_t r = RISK_LOW;
    if (rps >= crit) r = RISK_CRITICAL;
    else if (rps >= hi) r = RISK_HIGH;
    else if (rps >= med) r = RISK_MEDIUM;
    else r = RISK_LOW;

    // Escalate if errors are high (many 4xx/5xx)
    if (err_ratio >= 0.6 && r < RISK_HIGH) r = RISK_HIGH;
    if (err_ratio >= 0.8 && r < RISK_CRITICAL) r = RISK_CRITICAL;

    return r;
}

// --- Web Shell detection (Apache access.log heuristics) ---

static int ends_with_ci(const char* s, const char* suf) {
    if (!s || !suf) return 0;
    size_t ls = strlen(s);
    size_t lsu = strlen(suf);
    if (lsu == 0 || lsu > ls) return 0;
    const char* p = s + (ls - lsu);
    for (size_t i = 0; i < lsu; i++) {
        if ((char)tolower((unsigned char)p[i]) != (char)tolower((unsigned char)suf[i])) return 0;
    }
    return 1;
}

static int is_dyn_ext(const char* path) {
    return ends_with_ci(path, ".php") || ends_with_ci(path, ".phtml") || ends_with_ci(path, ".php5") ||
           ends_with_ci(path, ".asp") || ends_with_ci(path, ".aspx") || ends_with_ci(path, ".jsp") ||
           ends_with_ci(path, ".cgi") || ends_with_ci(path, ".pl");
}

// Returns a score >0 if the request line looks like webshell/backdoor activity.
// Higher scores imply higher confidence.
static int webshell_score(const char* method, const char* path) {
    if (!path || !path[0]) return 0;
    int score = 0;

    // Strong indicators: common webshell names/families.
    const char* strong[] = {"wso", "c99", "r57", "b374k", "cmd.php", "shell.php", "webshell", "backdoor", "uploader", "upload.php", "mini.php"};
    for (size_t i = 0; i < sizeof(strong)/sizeof(strong[0]); i++) {
        if (nsm_contains_ci(path, strong[i])) {
            score += 5;
            break;
        }
    }

    // Parameters/keywords commonly used for command execution.
    const char* params[] = {"cmd=", "exec=", "command=", "shell=", "system=", "passthru=", "popen=", "proc_open=", "eval=", "base64", "whoami", "uname", "id", "powershell", "wget", "curl"};
    for (size_t i = 0; i < sizeof(params)/sizeof(params[0]); i++) {
        if (nsm_contains_ci(path, params[i])) score += 2;
    }

    // Uploads dir with executable extension is a frequent post-exploitation pattern.
    if (nsm_contains_ci(path, "/wp-content/uploads/") && is_dyn_ext(path)) score += 6;
    if (nsm_contains_ci(path, "/uploads/") && is_dyn_ext(path)) score += 4;
    if (nsm_contains_ci(path, "/images/") && is_dyn_ext(path)) score += 3;
    if (nsm_contains_ci(path, "/cache/") && is_dyn_ext(path)) score += 3;
    if (nsm_contains_ci(path, "/tmp/") && is_dyn_ext(path)) score += 4;

    // Generic executable endpoints are mildly suspicious (only matters when paired with other signals).
    if (is_dyn_ext(path)) score += 1;

    // POST requests are slightly more suspicious for these endpoints.
    if (method && nsm_contains_ci(method, "post")) score += 1;

    return score;
}

static void emit_http_flood(mon_state_t* st, const ip_bucket_t* b, time_t now, risk_level_t risk, uint32_t total) {
    if (!st || !b || !st->ctx.logger || !st->ctx.opts) return;

    scan_event_t ev;
    memset(&ev, 0, sizeof(ev));
    snprintf(ev.ip, sizeof(ev.ip), "%s", b->ip);
    snprintf(ev.hostname, sizeof(ev.hostname), "%s", "");
    snprintf(ev.scan_type, sizeof(ev.scan_type), "%s", "HTTP_FLOOD");
    const char* tp = bucket_top_path(b);
    if (tp && tp[0]) {
        snprintf(ev.http_path, sizeof(ev.http_path), "%s", tp);
    } else {
        ev.http_path[0] = '\0';
    }
    ev.start_ts = b->window_start;
    ev.end_ts = now;
    ev.ports_unique = 0;
    ev.packets = (int)total; // here 'packets' = requests
    ev.risk = risk;

    // Reverse DNS + Geo best-effort
    (void)reverse_dns(ev.ip, ev.hostname, sizeof(ev.hostname));
    if (st->ctx.geo && st->ctx.opts->geo_enabled) {
        geo_lookup_ip(st->ctx.geo, ev.ip, &ev);
    }

    logger_push_event(st->ctx.logger, &ev);

    if (st->ctx.opts->sound && (risk == RISK_HIGH || risk == RISK_CRITICAL)) {
        fputc('\a', stdout);
        fflush(stdout);
    }
}

static void emit_web_shell(mon_state_t* st, const ip_bucket_t* b, time_t now, risk_level_t risk, uint32_t hits, uint32_t score) {
    if (!st || !b || !st->ctx.logger || !st->ctx.opts) return;

    scan_event_t ev;
    memset(&ev, 0, sizeof(ev));
    snprintf(ev.ip, sizeof(ev.ip), "%s", b->ip);
    snprintf(ev.hostname, sizeof(ev.hostname), "%s", "");
    snprintf(ev.scan_type, sizeof(ev.scan_type), "%s", "WEB_SHELL");

    // Best-effort: log the last suspicious path we saw.
    if (b->ws_last_path[0]) {
        snprintf(ev.http_path, sizeof(ev.http_path), "%s", b->ws_last_path);
    } else {
        ev.http_path[0] = '\0';
    }

    ev.start_ts = b->ws_window_start;
    ev.end_ts = now;
    ev.ports_unique = 0;
    ev.packets = (int)hits; // here 'packets' = suspicious requests
    ev.risk = risk;

    // Reverse DNS + Geo best-effort
    (void)reverse_dns(ev.ip, ev.hostname, sizeof(ev.hostname));
    if (st->ctx.geo && st->ctx.opts->geo_enabled) {
        geo_lookup_ip(st->ctx.geo, ev.ip, &ev);
    }

    // Encode heuristic score in hostname if empty? No: keep clean. The JSONL will still contain packets+risk+http_path.
    (void)score;

    logger_push_event(st->ctx.logger, &ev);

    if (st->ctx.opts->sound && (risk == RISK_HIGH || risk == RISK_CRITICAL)) {
        fputc('\a', stdout);
        fflush(stdout);
    }
}


static void sweep_and_alert(mon_state_t* st, time_t now) {
    if (!st || !st->ctx.opts) return;

    const int http_window_sec = 10;
    const int http_cooldown_sec = 15;

    const int ws_window_sec = 60;
    const int ws_cooldown_sec = 30;

    for (size_t i=0;i<sizeof(st->buckets)/sizeof(st->buckets[0]);i++) {
        ip_bucket_t* b = &st->buckets[i];
        if (!b->used) continue;

        // Evict very old buckets to keep memory bounded.
        if ((now - b->last_seen > 300) && (now - b->ws_last_seen > 300)) {
            b->used = false;
            continue;
        }

        // --- HTTP Flood aggregation (10s windows) ---
        if (now - b->window_start >= http_window_sec) {
            uint32_t total = b->count;
            if (total > 0) {
                double rps = (double)total / (double)http_window_sec;
                double err_ratio = (double)(b->c4xx + b->c5xx) / (double)total;
                risk_level_t risk = risk_from_stats(st->ctx.opts->log_level, rps, err_ratio);

                // Only emit if Apache monitoring enabled at runtime.
                if (st->ctx.opts->apache_http_flood) {
                    if (risk >= RISK_MEDIUM) {
                        if (b->last_alert == 0 || (now - b->last_alert) >= http_cooldown_sec) {
                            emit_http_flood(st, b, now, risk, total);
                            b->last_alert = now;
                        }
                    }
                }
            }

            // Reset HTTP window
            b->count = 0;
            b->c4xx = 0;
            b->c5xx = 0;
            memset(b->paths, 0, sizeof(b->paths));
            b->window_start = now;
        }

        // --- Web Shell heuristics (60s windows) ---
        if (now - b->ws_window_start >= ws_window_sec) {
            uint32_t hits = b->ws_count;
            uint32_t score = b->ws_score;

            if (hits > 0) {
                // Risk is derived from both hit-count and heuristic score.
                risk_level_t risk = RISK_MEDIUM;
                if (score >= 12 || hits >= 5) risk = RISK_CRITICAL;
                else if (score >= 8 || hits >= 3) risk = RISK_HIGH;
                else if (score >= 4 || hits >= 1) risk = RISK_MEDIUM;
                else risk = RISK_LOW;

                // Emit only if the operator enabled this category in the UI (F5 -> Web Shell).
                if ((st->ctx.opts->event_type_mask & EVT_MASK_WEB_SHELL) != 0) {
                    if (risk >= RISK_MEDIUM) {
                        if (b->ws_last_alert == 0 || (now - b->ws_last_alert) >= ws_cooldown_sec) {
                            emit_web_shell(st, b, now, risk, hits, score);
                            b->ws_last_alert = now;
                        }
                    }
                }
            }

            // Reset Web Shell window
            b->ws_count = 0;
            b->ws_score = 0;
            b->ws_last_path[0] = '\0';
            b->ws_window_start = now;
        }
    }

    // --- Global per-path distributed flood + baseline spike (10s window) ---
    if (st->gwindow_start == 0) st->gwindow_start = now;
    if (now - st->gwindow_start >= http_window_sec) {
        const time_t wstart = st->gwindow_start;
        const uint32_t total = st->gcount;
        const double rps_total = (double)total / (double)http_window_sec;

        // EWMA baseline (best-effort)
        const double alpha = 0.20;
        if (st->ewma_rps <= 0.0) st->ewma_rps = rps_total;
        else st->ewma_rps = (alpha * rps_total) + ((1.0 - alpha) * st->ewma_rps);

        // Spike detection: compare against baseline and absolute thresholds (scaled up vs per-IP)
        double med, hi, crit;
        thresholds_for_level(st->ctx.opts->log_level, &med, &hi, &crit);
        med *= 5.0; hi *= 5.0; crit *= 5.0;

        risk_level_t spike_risk = RISK_LOW;
        if (rps_total >= crit || (st->ewma_rps > 0.0 && rps_total >= st->ewma_rps * 4.0 && rps_total >= hi)) spike_risk = RISK_CRITICAL;
        else if (rps_total >= hi || (st->ewma_rps > 0.0 && rps_total >= st->ewma_rps * 3.0 && rps_total >= med)) spike_risk = RISK_HIGH;
        else if (rps_total >= med || (st->ewma_rps > 0.0 && rps_total >= st->ewma_rps * 2.5 && rps_total >= (med * 0.8))) spike_risk = RISK_MEDIUM;

        if (st->ctx.opts->apache_http_flood && spike_risk >= RISK_MEDIUM) {
            if (st->last_spike_alert == 0 || (now - st->last_spike_alert) >= http_cooldown_sec) {
                emit_http_spike(st, now, wstart, spike_risk, total);
                st->last_spike_alert = now;
            }
        }

        // Distributed flood per-path: many IPs hitting the same endpoint
        const time_t cutoff = wstart; // count IPs seen during this window
        if (st->ctx.opts->apache_http_flood) {
            for (size_t i=0;i<sizeof(st->gpaths)/sizeof(st->gpaths[0]);i++) {
                gpath_bucket_t* pb = &st->gpaths[i];
                if (!pb->used) continue;
                if (pb->count == 0) continue;

                const double prps = (double)pb->count / (double)http_window_sec;
                const uint16_t uniq = gpath_unique_ip_count(pb, cutoff);
                risk_level_t dr = risk_from_dist(st->ctx.opts->log_level, prps, uniq);

                if (dr >= RISK_MEDIUM) {
                    if (st->last_ddos_alert == 0 || (now - st->last_ddos_alert) >= http_cooldown_sec) {
                        emit_http_ddos_path(st, pb, now, wstart, dr, pb->count, uniq);
                        st->last_ddos_alert = now;
                    }
                }
            }
        }

        // Reset global window + per-path buckets
        st->gcount = 0;
        st->gwindow_start = now;
        memset(st->gpaths, 0, sizeof(st->gpaths));
    }

}


static void check_sensitive(mon_state_t *st, ip_bucket_t *b, const char *method,
                            const char *path, int status, time_t now) {
    if (!st->ctx.opts->apache_http_flood || !st->ctx.logger || strcmp(method, "GET")) return;
    if (status != 200 && status != 206 && status != 401 && status != 403 && status != 404) return;
    char clean[256];
    size_t len = strcspn(path, "?#");
    if (len >= sizeof(clean)) return;
    memcpy(clean, path, len);
    clean[len] = 0;
    const char *file = strrchr(clean, '/');
    if (!file) return;
    bool secret = !strcasecmp(file, "/.env") || !strcasecmp(file, "/.env.production") ||
                  !strcasecmp(file, "/.env.local") || !strcasecmp(file, "/.htpasswd") ||
                  (len >= 12 && !strcasecmp(clean + len - 12, "/.git/config"));
    if (!secret && strcasecmp(file, "/backup.sql") && strcasecmp(file, "/database.sql") &&
        strcasecmp(file, "/wp-config.php.bak") && strcasecmp(file, "/dump.sql")) return;

    if (!b->sensitive_start || now - b->sensitive_start >= 60) {
        b->sensitive_start = now;
        b->sensitive_hits = 0;
        b->sensitive_alert = 0;
        b->possible_exposure = false;
    }
    b->sensitive_hits++;
    bool exposed = status == 200 || status == 206;
    if (b->possible_exposure || (!exposed && (b->sensitive_hits < 3 || b->sensitive_alert))) return;
    scan_event_t ev = {0};
    snprintf(ev.ip, sizeof(ev.ip), "%s", b->ip);
    snprintf(ev.scan_type, sizeof(ev.scan_type), "%s", secret ? "sensitive_file_probe" : "backup_file_probe");
    snprintf(ev.http_path, sizeof(ev.http_path), "%s", clean);
    snprintf(ev.evidence, sizeof(ev.evidence), "GET HTTP %d: %s", status,
             exposed ? "possibile esposizione, verificare il contenuto" : "richieste senza accesso");
    ev.start_ts = b->sensitive_start;
    ev.end_ts = now;
    ev.packets = b->sensitive_hits;
    ev.risk = exposed ? RISK_HIGH : RISK_MEDIUM;
    logger_push_event(st->ctx.logger, &ev);
    b->sensitive_alert = now;
    b->possible_exposure = exposed;
}

static int parse_apache_line(const char* line,
                            char* out_ip, size_t ip_sz,
                            char* out_method, size_t method_sz,
                            int* out_status,
                            char* out_path, size_t path_sz) {
    if (!line || !out_ip || ip_sz == 0) return -1;
    out_ip[0] = '\0';
    if (out_method && method_sz) out_method[0] = '\0';
    if (out_status) *out_status = 0;
    if (out_path && path_sz) out_path[0] = '\0';

    // Common/Combined log starts with client IP.
    const char* sp = strchr(line, ' ');
    if (!sp) return -1;
    size_t len = (size_t)(sp - line);
    if (len == 0 || len >= ip_sz) return -1;
    memcpy(out_ip, line, len);
    out_ip[len] = '\0';

    // Request is the first quoted token: "METHOD /path HTTP/x".
    const char* q1 = strchr(line, '"');
    const char* q2 = q1 ? strchr(q1 + 1, '"') : NULL;
    if (q1 && q2) {
        char req[512];
        size_t rlen = (size_t)(q2 - (q1 + 1));
        if (rlen >= sizeof(req)) rlen = sizeof(req) - 1;
        memcpy(req, q1 + 1, rlen);
        req[rlen] = '\0';

        // Split by spaces: method, path, proto
        char* spm = strchr(req, ' ');
        if (spm) {
            // METHOD
            if (out_method && method_sz) {
                size_t mlen = (size_t)(spm - req);
                if (mlen >= method_sz) mlen = method_sz - 1;
                memcpy(out_method, req, mlen);
                out_method[mlen] = '\0';
            }

            // PATH
            char* sp1 = spm;
            while (*sp1 == ' ') sp1++;
            char* sp2 = strchr(sp1, ' ');
            size_t plen = sp2 ? (size_t)(sp2 - sp1) : strlen(sp1);
            if (out_path && path_sz) {
                if (plen >= path_sz) plen = path_sz - 1;
                memcpy(out_path, sp1, plen);
                out_path[plen] = '\0';
            }
        }
    }

    // Status code is typically right after the request closing quote.
    if (!q2) return 0;
    const char* p = q2 + 1;
    while (*p == ' ') p++;
    int status = 0;
    if (*p && (*p >= '0' && *p <= '9')) {
        status = atoi(p);
        if (out_status) *out_status = status;
    }
    return 0;
}

static void* apache_thread(void* arg) {
    mon_state_t* st = (mon_state_t*)arg;
    if (!st || !st->ctx.opts || !st->ctx.stop_flag) return NULL;

    // If not configured, exit.
    if (!st->ctx.opts->apache_access_log[0]) return NULL;

    st->last_sweep = time(NULL);
    open_log(st);

    char line[2048];
    while (!*(st->ctx.stop_flag)) {
        time_t now = time(NULL);

        // Periodic sweep for completed windows.
        if (now != st->last_sweep) {
            st->last_sweep = now;
            sweep_and_alert(st, now);
        }

        reopen_if_rotated(st);
        if (!st->fp) {
            usleep(250 * 1000);
            continue;
        }

        if (!fgets(line, sizeof(line), st->fp)) {
            if (feof(st->fp)) {
                clearerr(st->fp);
                usleep(80 * 1000);
                continue;
            }
            // Error
            clearerr(st->fp);
            usleep(250 * 1000);
            continue;
        }

        st->last_pos = ftello(st->fp);

        char ip[APACHE_IP_MAX];
        char method[16];
        char path[APACHE_PATH_MAX];
        int status = 0;
        if (parse_apache_line(line, ip, sizeof(ip), method, sizeof(method), &status, path, sizeof(path)) != 0) {
            continue;
        }

        ip_bucket_t* b = get_bucket(st, ip, now);
        if (!b) continue;
        check_sensitive(st, b, method, path, status, now);
        // Update counters
        b->count++;
        st->gcount++;
        if (st->gwindow_start == 0) st->gwindow_start = now;
        if (path[0]) {
            gpath_bucket_t* pb = get_gpath_bucket(st, path, now);
            if (pb) {
                pb->count++;
                gpath_add_ip(pb, ip, now);
            }
        }
        b->last_seen = now;
        if (path[0]) bucket_add_path(b, path);
        if (status >= 400 && status <= 499) b->c4xx++;
        if (status >= 500 && status <= 599) b->c5xx++;

        // Web Shell best-effort heuristics (based on request line only)
        int ws = webshell_score(method, path);
        if (ws > 0) {
            b->ws_count++;
            b->ws_score += (uint32_t)ws;
            b->ws_last_seen = now;
            if (path[0]) {
                snprintf(b->ws_last_path, sizeof(b->ws_last_path), "%s", path);
            }
        }
    }

    if (st->fp) {
        fclose(st->fp);
        st->fp = NULL;
    }
    free(st);
    return NULL;
}

int apache_monitor_start(pthread_t* out_thread, const apache_monitor_ctx_t* ctx) {
    if (!out_thread || !ctx || !ctx->opts || !ctx->stop_flag) return -1;
    if (!ctx->opts->apache_access_log[0]) return -1;

    mon_state_t* st = (mon_state_t*)calloc(1, sizeof(mon_state_t));
    if (!st) return -1;
    st->ctx = *ctx;

    pthread_t th;
    if (pthread_create(&th, NULL, apache_thread, st) != 0) {
        free(st);
        return -1;
    }
    *out_thread = th;
    return 0;
}
