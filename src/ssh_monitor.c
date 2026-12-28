#include "ssh_monitor.h"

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
#include <poll.h>

#define SSH_IP_MAX 64
#define SSH_USER_MAX 64

#define SSH_WINDOW_SEC 300
#define SSH_ALERT_COOLDOWN_SEC 20
#define SSH_SUCCESS_COOLDOWN_SEC 60
#define SSH_SUCCESS_TRIGGER_FAILS 3
#define SSH_FAIL_RING 256
#define SSH_SUCC_RING 64

#define SSH_SPRAY_USER_SLOTS 512
#define SSH_SPRAY_IP_SLOTS 64
#define SSH_SPRAY_FAIL_RING 512
#define SSH_SPRAY_ALERT_COOLDOWN_SEC 30

typedef struct {
    char ip[SSH_IP_MAX];
    char last_user[SSH_USER_MAX];
    char last_method[24];

    // Sliding window (circular queues of timestamps)
    time_t fail_ts[SSH_FAIL_RING];
    uint16_t fail_head, fail_tail, fail_len;

    time_t succ_ts[SSH_SUCC_RING];
    uint16_t succ_head, succ_tail, succ_len;

    // Cached counts (derived from queues)
    uint32_t fails;
    uint32_t success;

    time_t last_seen;
    time_t last_alert;
    time_t last_success_alert;
    bool used;
} ip_bucket_t;


typedef struct {
    char ip[SSH_IP_MAX];
    time_t last_seen;
} spray_ip_t;

typedef struct {
    char user[SSH_USER_MAX];

    time_t fail_ts[SSH_SPRAY_FAIL_RING];
    uint16_t fail_head, fail_tail, fail_len;

    spray_ip_t ips[SSH_SPRAY_IP_SLOTS];

    uint32_t fails;
    uint16_t uniq_ips;

    time_t last_seen;
    time_t last_alert;
    bool used;
} user_bucket_t;


typedef struct {
    ssh_monitor_ctx_t ctx;
    FILE* fp;
    bool is_journal;
    dev_t dev;
    ino_t ino;
    off_t last_pos;

    ip_bucket_t buckets[1024];
    user_bucket_t user_buckets[SSH_SPRAY_USER_SLOTS];


} mon_state_t;

static bool is_journal_source(const char* s) {
    return s && strncmp(s, "journal:", 8) == 0;
}

// Open a journald follower using journalctl.
// Source format: "journal:<unit>" (example: journal:ssh)
static FILE* open_journal(const char* source) {
    if (!source || !is_journal_source(source)) return NULL;
    const char* unit = source + 8;
    if (!unit || !unit[0]) unit = "ssh";

    // Use --no-pager and -o cat to get clean lines.
    // --since now avoids dumping the backlog.
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "journalctl -u %s -f -o cat --no-pager --since now", unit);
    return popen(cmd, "r");
}

static int file_stat(const char* path, struct stat* st) {
    if (!path || !path[0]) return -1;
    if (stat(path, st) != 0) return -1;
    return 0;
}

static void open_log(mon_state_t* st) {
    if (!st || !st->ctx.opts) return;
    const char* path = st->ctx.opts->ssh_auth_log;
    if (!path || !path[0]) return;

    // Journald mode
    if (is_journal_source(path)) {
        st->fp = open_journal(path);
        st->is_journal = (st->fp != NULL);
        st->last_pos = 0;
        return;
    }

    struct stat sb;
    if (file_stat(path, &sb) != 0) return;

    FILE* fp = fopen(path, "r");
    if (!fp) return;

    // tail -f behavior
    fseeko(fp, 0, SEEK_END);
    st->last_pos = ftello(fp);
    st->fp = fp;
    st->is_journal = false;
    st->dev = sb.st_dev;
    st->ino = sb.st_ino;
}

static void reopen_if_rotated(mon_state_t* st) {
    if (!st || !st->ctx.opts) return;
    const char* path = st->ctx.opts->ssh_auth_log;
    if (!path || !path[0]) return;

    // In journald mode, the follower is continuous; if it dies, reopen.
    if (is_journal_source(path)) {
        if (!st->fp) {
            st->fp = open_journal(path);
            st->is_journal = (st->fp != NULL);
        }
        return;
    }

    struct stat sb;
    if (file_stat(path, &sb) != 0) return;

    if (!st->fp) {
        open_log(st);
        return;
    }

    // rotated
    if (sb.st_dev != st->dev || sb.st_ino != st->ino) {
        fclose(st->fp);
        st->fp = NULL;
        open_log(st);
        return;
    }

    // truncated
    if (sb.st_size < st->last_pos) {
        fseeko(st->fp, 0, SEEK_END);
        st->last_pos = ftello(st->fp);
    }
}


static inline void q_reset(uint16_t* head, uint16_t* tail, uint16_t* len) {
    *head = 0; *tail = 0; *len = 0;
}

static inline void q_push(time_t* arr, uint16_t cap, uint16_t* head, uint16_t* tail, uint16_t* len, time_t ts) {
    if (!arr || cap == 0) return;
    arr[*head] = ts;
    *head = (uint16_t)((*head + 1u) % cap);
    if (*len == cap) {
        // overwrite oldest
        *tail = (uint16_t)((*tail + 1u) % cap);
    } else {
        (*len)++;
    }
}

static inline void q_prune_older(time_t* arr, uint16_t cap, uint16_t* tail, uint16_t* len, time_t cutoff) {
    if (!arr || cap == 0) return;
    while (*len > 0) {
        time_t t = arr[*tail];
        if (t >= cutoff) break;
        *tail = (uint16_t)((*tail + 1u) % cap);
        (*len)--;
    }
}

static inline time_t bucket_window_start(const ip_bucket_t* b, time_t now) {
    if (!b) return now;
    time_t a = 0, c = 0;
    if (b->fail_len > 0) a = b->fail_ts[b->fail_tail];
    if (b->succ_len > 0) c = b->succ_ts[b->succ_tail];
    if (a && c) return (a < c) ? a : c;
    return a ? a : (c ? c : now);
}

static ip_bucket_t* get_bucket(mon_state_t* st, const char* ip, time_t now) {
    if (!st || !ip || !ip[0]) return NULL;
    unsigned h = 5381u;
    for (const unsigned char* p = (const unsigned char*)ip; *p; p++) {
        h = ((h << 5) + h) + (unsigned)(*p);
    }
    size_t idx = (size_t)(h % (sizeof(st->buckets)/sizeof(st->buckets[0])));

    for (size_t i=0;i<sizeof(st->buckets)/sizeof(st->buckets[0]);i++) {
        size_t k = (idx + i) % (sizeof(st->buckets)/sizeof(st->buckets[0]));
        ip_bucket_t* b = &st->buckets[k];
        if (!b->used) {
            b->used = true;
            snprintf(b->ip, sizeof(b->ip), "%s", ip);
            b->last_user[0] = '\0';
            b->last_method[0] = '\0';

            q_reset(&b->fail_head, &b->fail_tail, &b->fail_len);
            q_reset(&b->succ_head, &b->succ_tail, &b->succ_len);
            b->fails = 0;
            b->success = 0;
            b->last_seen = now;
            b->last_alert = 0;
            b->last_success_alert = 0;
            return b;
        }
        if (strncmp(b->ip, ip, sizeof(b->ip)) == 0) {
            return b;
        }
    }
    // table full -> clobber
    ip_bucket_t* b = &st->buckets[idx];
    b->used = true;
    snprintf(b->ip, sizeof(b->ip), "%s", ip);
    b->last_user[0] = '\0';
    b->last_method[0] = '\0';

    q_reset(&b->fail_head, &b->fail_tail, &b->fail_len);
    q_reset(&b->succ_head, &b->succ_tail, &b->succ_len);
    b->fails = 0;
    b->success = 0;
    b->last_seen = now;
    b->last_alert = 0;
    b->last_success_alert = 0;
    return b;
}


// --- Password spraying detection (many IPs -> same user) ---

static void spray_add_ip(user_bucket_t* b, const char* ip, time_t now) {
    if (!b || !ip || !ip[0]) return;
    for (size_t i=0;i<SSH_SPRAY_IP_SLOTS;i++) {
        if (b->ips[i].ip[0] && strcmp(b->ips[i].ip, ip) == 0) {
            b->ips[i].last_seen = now;
            return;
        }
    }
    for (size_t i=0;i<SSH_SPRAY_IP_SLOTS;i++) {
        if (!b->ips[i].ip[0]) {
            snprintf(b->ips[i].ip, sizeof(b->ips[i].ip), "%s", ip);
            b->ips[i].last_seen = now;
            return;
        }
    }
    // replace oldest
    size_t oldest_i = 0;
    time_t oldest_t = b->ips[0].last_seen;
    for (size_t i=1;i<SSH_SPRAY_IP_SLOTS;i++) {
        if (b->ips[i].last_seen < oldest_t) {
            oldest_t = b->ips[i].last_seen;
            oldest_i = i;
        }
    }
    snprintf(b->ips[oldest_i].ip, sizeof(b->ips[oldest_i].ip), "%s", ip);
    b->ips[oldest_i].last_seen = now;
}

static uint16_t spray_count_uniq_ips(user_bucket_t* b, time_t cutoff) {
    if (!b) return 0;
    uint16_t c = 0;
    for (size_t i=0;i<SSH_SPRAY_IP_SLOTS;i++) {
        if (!b->ips[i].ip[0]) continue;
        if (b->ips[i].last_seen >= cutoff) c++;
    }
    b->uniq_ips = c;
    return c;
}

static user_bucket_t* get_user_bucket(mon_state_t* st, const char* user, time_t now) {
    if (!st || !user || !user[0]) return NULL;
    unsigned h = 5381u;
    for (const unsigned char* p=(const unsigned char*)user; *p; p++) {
        h = ((h<<5)+h) + (unsigned)(*p);
    }
    size_t idx = (size_t)(h % (sizeof(st->user_buckets)/sizeof(st->user_buckets[0])));

    for (size_t i=0;i<sizeof(st->user_buckets)/sizeof(st->user_buckets[0]);i++) {
        size_t k = (idx + i) % (sizeof(st->user_buckets)/sizeof(st->user_buckets[0]));
        user_bucket_t* b = &st->user_buckets[k];
        if (!b->used) {
            b->used = true;
            snprintf(b->user, sizeof(b->user), "%s", user);
            q_reset(&b->fail_head, &b->fail_tail, &b->fail_len);
            memset(b->ips, 0, sizeof(b->ips));
            b->fails = 0;
            b->uniq_ips = 0;
            b->last_seen = now;
            b->last_alert = 0;
            return b;
        }
        if (strncmp(b->user, user, sizeof(b->user)) == 0) {
            b->last_seen = now;
            return b;
        }
    }
    user_bucket_t* b = &st->user_buckets[idx];
    b->used = true;
    snprintf(b->user, sizeof(b->user), "%s", user);
    q_reset(&b->fail_head, &b->fail_tail, &b->fail_len);
    memset(b->ips, 0, sizeof(b->ips));
    b->fails = 0;
    b->uniq_ips = 0;
    b->last_seen = now;
    b->last_alert = 0;
    return b;
}

static void spray_thresholds_for_level(log_level_t lvl, uint16_t* med_ips, uint16_t* hi_ips, uint16_t* crit_ips,
                                       uint32_t* med_fails, uint32_t* hi_fails, uint32_t* crit_fails) {
    switch (lvl) {
        case LOG_LOW:
            *med_ips = 5;  *hi_ips = 10;  *crit_ips = 20;
            *med_fails = 8; *hi_fails = 20; *crit_fails = 40;
            return;
        case LOG_MEDIUM:
            *med_ips = 7;  *hi_ips = 15;  *crit_ips = 30;
            *med_fails = 12; *hi_fails = 30; *crit_fails = 60;
            return;
        case LOG_HIGH:
        default:
            *med_ips = 10; *hi_ips = 20; *crit_ips = 40;
            *med_fails = 16; *hi_fails = 40; *crit_fails = 80;
            return;
    }
}

static risk_level_t spray_risk(log_level_t lvl, uint32_t fails, uint16_t uniq_ips) {
    uint16_t med_ips, hi_ips, crit_ips;
    uint32_t med_f, hi_f, crit_f;
    spray_thresholds_for_level(lvl, &med_ips, &hi_ips, &crit_ips, &med_f, &hi_f, &crit_f);
    if (fails >= crit_f && uniq_ips >= crit_ips) return RISK_CRITICAL;
    if (fails >= hi_f && uniq_ips >= hi_ips) return RISK_HIGH;
    if (fails >= med_f && uniq_ips >= med_ips) return RISK_MEDIUM;
    return RISK_LOW;
}

static void emit_ssh_spray(mon_state_t* st, const user_bucket_t* b, time_t now, risk_level_t risk) {
    if (!st || !b || !st->ctx.logger || !st->ctx.opts) return;

    scan_event_t ev;
    memset(&ev, 0, sizeof(ev));
    snprintf(ev.ip, sizeof(ev.ip), "%s", "MULTI");
    snprintf(ev.hostname, sizeof(ev.hostname), "%s", "");
    snprintf(ev.scan_type, sizeof(ev.scan_type), "%s", "SSH_SPRAY");
    snprintf(ev.ssh_user, sizeof(ev.ssh_user), "%s", b->user);
    ev.ssh_failures = (int)b->fails;
    ev.ssh_success = 0;
    size_t used = snprintf(ev.evidence, sizeof(ev.evidence), "%u IP in %d s, campione:",
                           b->uniq_ips, SSH_WINDOW_SEC);
    for (size_t i = 0; i < SSH_SPRAY_IP_SLOTS && used < sizeof(ev.evidence); i++) {
        const spray_ip_t *entry = &b->ips[i];
        if (!entry->ip[0] || entry->last_seen < now - SSH_WINDOW_SEC) continue;
        size_t len = strlen(entry->ip);
        if (used + len + 2 > sizeof(ev.evidence)) break;
        ev.evidence[used++] = ' ';
        memcpy(ev.evidence + used, entry->ip, len + 1);
        used += len;
    }
    if (b->fail_len > 0) ev.start_ts = b->fail_ts[b->fail_tail];
    else ev.start_ts = now;
    ev.end_ts = now;
    ev.ports_unique = (int)b->uniq_ips; // overload: distinct IPs
    ev.packets = (int)b->fails;         // overload: total attempts
    ev.risk = risk;

    logger_push_event(st->ctx.logger, &ev);

    if (st->ctx.opts->sound && (risk == RISK_HIGH || risk == RISK_CRITICAL)) {
        fputc('\a', stdout);
        fflush(stdout);
    }
}

static void thresholds_for_level(log_level_t lvl, uint32_t* med, uint32_t* hi, uint32_t* crit) {
    // Attempt count thresholds per window.
    switch (lvl) {
        case LOG_LOW:
            *med = 3; *hi = 8; *crit = 15;
            return;
        case LOG_MEDIUM:
            *med = 6; *hi = 15; *crit = 30;
            return;
        case LOG_HIGH:
        default:
            *med = 10; *hi = 25; *crit = 50;
            return;
    }
}

static risk_level_t risk_from_fails(log_level_t lvl, uint32_t fails) {
    uint32_t med, hi, crit;
    thresholds_for_level(lvl, &med, &hi, &crit);
    if (fails >= crit) return RISK_CRITICAL;
    if (fails >= hi) return RISK_HIGH;
    if (fails >= med) return RISK_MEDIUM;
    return RISK_LOW;
}

static void emit_ssh_bruteforce(mon_state_t* st, const ip_bucket_t* b, time_t now, risk_level_t risk) {
    if (!st || !b || !st->ctx.logger || !st->ctx.opts) return;

    scan_event_t ev;
    memset(&ev, 0, sizeof(ev));
    snprintf(ev.ip, sizeof(ev.ip), "%s", b->ip);
    ev.hostname[0] = '\0';
    snprintf(ev.scan_type, sizeof(ev.scan_type), "%s", "SSH_BRUTEFORCE");
    ev.http_path[0] = '\0';

    if (b->last_user[0]) {
        snprintf(ev.ssh_user, sizeof(ev.ssh_user), "%s", b->last_user);
    } else {
        ev.ssh_user[0] = '\0';
    }
    ev.ssh_failures = (int)b->fails;
    ev.ssh_success  = (int)b->success;

    ev.start_ts = bucket_window_start(b, now);
    ev.end_ts = now;
    ev.ports_unique = 1;
    ev.packets = (int)b->fails; // for charts: treat as attempts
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


static void emit_ssh_bruteforce_success(mon_state_t* st, const ip_bucket_t* b, time_t now) {
    if (!st || !b || !st->ctx.logger || !st->ctx.opts) return;

    scan_event_t ev;
    memset(&ev, 0, sizeof(ev));
    snprintf(ev.ip, sizeof(ev.ip), "%s", b->ip);
    ev.hostname[0] = '\0';
    snprintf(ev.scan_type, sizeof(ev.scan_type), "%s", "SSH_BRUTEFORCE_SUCCESS");
    ev.http_path[0] = '\0';

    if (b->last_user[0]) snprintf(ev.ssh_user, sizeof(ev.ssh_user), "%s", b->last_user);
    else ev.ssh_user[0] = '\0';

    ev.ssh_failures = (int)b->fails;
    ev.ssh_success  = (int)b->success;

    ev.start_ts = bucket_window_start(b, now);
    ev.end_ts   = now;
    ev.ports_unique = 1;
    ev.packets = (int)(b->fails + b->success);
    ev.risk = RISK_CRITICAL;

    (void)reverse_dns(ev.ip, ev.hostname, sizeof(ev.hostname));
    if (st->ctx.geo && st->ctx.opts->geo_enabled) {
        geo_lookup_ip(st->ctx.geo, ev.ip, &ev);
    }

    logger_push_event(st->ctx.logger, &ev);

    if (st->ctx.opts->sound) {
        fputc('', stdout);
        fflush(stdout);
    }
}

// Extract the first IPv4/IPv6 token after the word "from".
static int extract_ip_after_from(const char* line, char* out, size_t out_len) {
    if (!line || !out || out_len == 0) return 0;
    const char* p = strstr(line, " from ");
    if (!p) p = strstr(line, "from ");
    if (!p) return 0;
    p = strstr(p, "from");
    if (!p) return 0;
    p += 4;
    while (*p == ' ') p++;
    size_t i=0;
    while (*p && *p != ' ' && *p != '\t' && *p != '\n' && i+1<out_len) {
        out[i++] = *p++;
    }
    out[i] = '\0';
    return i > 0;
}

// Extract IP from PAM style messages: "rhost=1.2.3.4" or "rhost=2001:...".
static int extract_ip_from_rhost(const char* line, char* out, size_t out_len) {
    if (!line || !out || out_len == 0) return 0;
    const char* p = strstr(line, "rhost=");
    if (!p) return 0;
    p += strlen("rhost=");
    size_t i=0;
    while (*p && *p!=' ' && *p!='\t' && *p!='\n' && i+1<out_len) {
        out[i++] = *p++;
    }
    out[i] = '\0';
    return i > 0;
}

// Extract last username (best-effort)
static void extract_method(const char* line, char* out, size_t out_len) {
    if (!out || out_len == 0) return;
    out[0] = '\0';
    if (!line) return;

    if (strstr(line, "Accepted password") != NULL) {
        snprintf(out, out_len, "%s", "password");
        return;
    }
    if (strstr(line, "Accepted publickey") != NULL) {
        snprintf(out, out_len, "%s", "publickey");
        return;
    }
    if (strstr(line, "Accepted keyboard-interactive") != NULL || strstr(line, "Accepted keyboard-interactive/pam") != NULL) {
        snprintf(out, out_len, "%s", "kbd-int");
        return;
    }
}

static void extract_user(const char* line, char* out, size_t out_len) {
    if (!out || out_len == 0) return;
    out[0] = '\0';
    if (!line) return;

    // "Failed password for <user> from ..."
    const char* p = strstr(line, "Failed password for ");
    if (p) {
        p += strlen("Failed password for ");
        // might be "invalid user <user>"
        const char* inv = strstr(p, "invalid user ");
        if (inv == p) {
            p += strlen("invalid user ");
        }
        size_t i=0;
        while (*p && *p!=' ' && *p!='\t' && i+1<out_len) {
            out[i++] = *p++;
        }
        out[i] = '\0';
        return;
    }
    p = strstr(line, "Failed keyboard-interactive");
    if (p && (p = strstr(p, " for "))) {
        p += 5;
        if (!strncmp(p, "invalid user ", 13)) p += 13;
        size_t len = strcspn(p, " \t\n");
        if (len >= out_len) return;
        memcpy(out, p, len);
        out[len] = 0;
        return;
    }
    // "Invalid user <user> from ..."
    p = strstr(line, "Invalid user ");
    if (p) {
        p += strlen("Invalid user ");
        size_t i=0;
        while (*p && *p!=' ' && *p!='\t' && i+1<out_len) {
            out[i++] = *p++;
        }
        out[i] = '\0';
        return;
    }

    // PAM style: "user=<name>"
    p = strstr(line, " user=");
    if (p) {
        p += strlen(" user=");
        size_t i=0;
        while (*p && *p!=' ' && *p!='\t' && *p!='\n' && i+1<out_len) {
            out[i++] = *p++;
        }
        out[i] = '\0';
        return;
    }

    // AllowUsers style: "User <name> from ... not allowed ..."
    p = strstr(line, "User ");
    if (p) {
        p += strlen("User ");
        size_t i=0;
        while (*p && *p!=' ' && *p!='\t' && *p!='\n' && i+1<out_len) {
            out[i++] = *p++;
        }
        out[i] = '\0';
        return;
    }
}

static void process_line(mon_state_t* st, const char* line, time_t now) {
    if (!st || !line || !st->ctx.opts) return;

    // Only sshd lines
    if (!strstr(line, "sshd")) return;

    // A single attempt may also generate PAM, invalid-user and disconnect records.
    const bool is_fail = strstr(line, "Failed password for ") ||
                         strstr(line, "Failed keyboard-interactive");
    const bool is_success =
        (strstr(line, "Accepted password") != NULL) ||
        (strstr(line, "Accepted publickey") != NULL) ||
        (strstr(line, "Accepted keyboard-interactive") != NULL) ||
        (strstr(line, "Accepted keyboard-interactive/pam") != NULL);
    if (!is_fail && !is_success) return;

    char ip[SSH_IP_MAX];
    if (!extract_ip_after_from(line, ip, sizeof(ip))) {
        if (!extract_ip_from_rhost(line, ip, sizeof(ip))) return;
    }

    ip_bucket_t* b = get_bucket(st, ip, now);
    if (!b) return;
    b->last_seen = now;

    char user[SSH_USER_MAX];
    extract_user(line, user, sizeof(user));
    if (user[0]) {
        snprintf(b->last_user, sizeof(b->last_user), "%s", user);
    }
    // Sliding window (true): keep timestamps for fails/success and prune older than SSH_WINDOW_SEC
    const time_t cutoff = now - SSH_WINDOW_SEC;

    if (is_fail) {
        q_push(b->fail_ts, SSH_FAIL_RING, &b->fail_head, &b->fail_tail, &b->fail_len, now);

        // Password spraying: many IPs failing for the same user within the window
        if (user[0]) {
            user_bucket_t* ub = get_user_bucket(st, user, now);
            if (ub) {
                q_push(ub->fail_ts, SSH_SPRAY_FAIL_RING, &ub->fail_head, &ub->fail_tail, &ub->fail_len, now);
                spray_add_ip(ub, ip, now);
                q_prune_older(ub->fail_ts, SSH_SPRAY_FAIL_RING, &ub->fail_tail, &ub->fail_len, cutoff);
                ub->fails = (uint32_t)ub->fail_len;
                spray_count_uniq_ips(ub, cutoff);
                ub->last_seen = now;

                risk_level_t sr = spray_risk(st->ctx.opts->log_level, ub->fails, ub->uniq_ips);
                if (st->ctx.opts->ssh_bruteforce && sr >= RISK_MEDIUM) {
                    if (ub->last_alert == 0 || (now - ub->last_alert) >= SSH_SPRAY_ALERT_COOLDOWN_SEC) {
                        emit_ssh_spray(st, ub, now, sr);
                        ub->last_alert = now;
                    }
                }
            }
        }
    }
    if (is_success) {
        q_push(b->succ_ts, SSH_SUCC_RING, &b->succ_head, &b->succ_tail, &b->succ_len, now);
        char m[24];
        extract_method(line, m, sizeof(m));
        if (m[0]) snprintf(b->last_method, sizeof(b->last_method), "%s", m);
    }

    // prune queues
    q_prune_older(b->fail_ts, SSH_FAIL_RING, &b->fail_tail, &b->fail_len, cutoff);
    q_prune_older(b->succ_ts, SSH_SUCC_RING, &b->succ_tail, &b->succ_len, cutoff);

    b->fails = (uint32_t)b->fail_len;
    b->success = (uint32_t)b->succ_len;

    // emit when threshold reached (medium+) and cooldown passed
    risk_level_t risk = risk_from_fails(st->ctx.opts->log_level, b->fails);
    if (st->ctx.opts->ssh_bruteforce && risk >= RISK_MEDIUM && b->fails >= 3) {
        if (b->last_alert == 0 || (now - b->last_alert) >= SSH_ALERT_COOLDOWN_SEC) {
            emit_ssh_bruteforce(st, b, now, risk);
            b->last_alert = now;
        }
    }

    // emit when an Accepted appears after some recent fails (very high priority)
    if (st->ctx.opts->ssh_bruteforce && is_success && b->fails >= SSH_SUCCESS_TRIGGER_FAILS) {
        if (b->last_success_alert == 0 || (now - b->last_success_alert) >= SSH_SUCCESS_COOLDOWN_SEC) {
            emit_ssh_bruteforce_success(st, b, now);
            b->last_success_alert = now;
        }
    }

    // Evict stale buckets to keep memory bounded
    for (size_t i=0;i<sizeof(st->buckets)/sizeof(st->buckets[0]);i++) {
        ip_bucket_t* x = &st->buckets[i];
        if (!x->used) continue;
        if (now - x->last_seen > (SSH_WINDOW_SEC * 3)) {
            x->used = false;
        }
    }

    // Evict stale user buckets (spray) to keep memory bounded
    for (size_t i=0;i<sizeof(st->user_buckets)/sizeof(st->user_buckets[0]);i++) {
        user_bucket_t* u = &st->user_buckets[i];
        if (!u->used) continue;
        if (now - u->last_seen > (SSH_WINDOW_SEC * 3)) {
            u->used = false;
        }
    }
}

static void* ssh_thread(void* arg) {
    mon_state_t* st = (mon_state_t*)arg;
    if (!st || !st->ctx.opts || !st->ctx.logger || !st->ctx.stop_flag) return NULL;

    if (!st->ctx.opts->ssh_bruteforce || !st->ctx.opts->ssh_auth_log[0]) {
        return NULL;
    }

    open_log(st);

    char line[2048];
    while (!*(st->ctx.stop_flag)) {
        reopen_if_rotated(st);

        if (!st->fp) {
            usleep(250 * 1000);
            continue;
        }

        if (st->is_journal) {
            // journalctl -f blocks on read; use poll() so we can stop promptly.
            int fd = fileno(st->fp);
            struct pollfd pfd = {0};
            pfd.fd = fd;
            pfd.events = POLLIN;
            int prc = poll(&pfd, 1, 200);
            if (prc > 0 && (pfd.revents & POLLIN)) {
                if (fgets(line, sizeof(line), st->fp)) {
                    size_t n = strlen(line);
                    if (n && (line[n-1] == '\n' || line[n-1] == '\r')) line[n-1] = '\0';
                    if (n > 1 && line[n-2] == '\r') line[n-2] = '\0';
                    process_line(st, line, time(NULL));
                } else {
                    // journalctl exited; reopen
                    pclose(st->fp);
                    st->fp = NULL;
                    st->is_journal = false;
                }
            }
            continue;
        }

        // File mode: Read available lines
        while (fgets(line, sizeof(line), st->fp)) {
            st->last_pos = ftello(st->fp);
            // Strip newline
            size_t n = strlen(line);
            if (n && (line[n-1] == '\n' || line[n-1] == '\r')) line[n-1] = '\0';
            if (n > 1 && line[n-2] == '\r') line[n-2] = '\0';
            process_line(st, line, time(NULL));
        }

        // If EOF, clear error and wait
        clearerr(st->fp);
        usleep(200 * 1000);
    }

    if (st->fp) {
        if (st->is_journal) {
            pclose(st->fp);
        } else {
            fclose(st->fp);
        }
        st->fp = NULL;
    }
    free(st);
    return NULL;
}

int ssh_monitor_start(pthread_t* out_thread, const ssh_monitor_ctx_t* ctx) {
    if (!out_thread || !ctx || !ctx->opts || !ctx->logger || !ctx->stop_flag) return -1;
    if (!ctx->opts->ssh_bruteforce || !ctx->opts->ssh_auth_log[0]) return -1;

    mon_state_t* st = (mon_state_t*)calloc(1, sizeof(mon_state_t));
    if (!st) return -1;
    st->ctx = *ctx;
    st->fp = NULL;
    st->last_pos = 0;

    int rc = pthread_create(out_thread, NULL, ssh_thread, st);
    if (rc != 0) {
        free(st);
        return -1;
    }
    return 0;
}
