#include "common.h"
#include "netif.h"
#include "scanner.h"
#include "capture.h"
#include "logger.h"
#include "geo.h"
#include "ui.h"
#include "apache_monitor.h"
#include "ssh_monitor.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <signal.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>

static int file_exists(const char* path) {
    struct stat st;
    return path && stat(path, &st) == 0;
}

// Best-effort heuristic: check whether a log file appears to contain sshd/auth
// entries. Some systems keep /var/log/auth.log non-empty (cron/sudo) while
// sshd logs only to journald; in that case tailing auth.log will never see
// brute-force attempts.
static int file_has_ssh_activity(const char* path) {
    if (!path || !path[0]) return 0;
    FILE* fp = fopen(path, "r");
    if (!fp) return 0;

    // Read only the tail of the file (fast) and look for sshd markers.
    const long max_tail = 128 * 1024; // 128 KiB
    if (fseeko(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return 0;
    }
    off_t end = ftello(fp);
    if (end < 0) {
        fclose(fp);
        return 0;
    }
    off_t start = end > max_tail ? (end - max_tail) : 0;
    (void)fseeko(fp, start, SEEK_SET);

    char buf[4096];
    int found = 0;
    while (fgets(buf, sizeof(buf), fp)) {
        // Typical sshd markers across distros and auth stacks.
        if (strstr(buf, "sshd") ||
            strstr(buf, "Failed password") ||
            strstr(buf, "Invalid user") ||
            strstr(buf, "Accepted password") ||
            strstr(buf, "Accepted publickey") ||
            strstr(buf, "keyboard-interactive") ||
            strstr(buf, "pam_unix(sshd:auth)") ||
            strstr(buf, "kex_exchange_identification") ||
            strstr(buf, "not allowed because not listed in AllowUsers")) {
            found = 1;
            break;
        }
    }
    fclose(fp);
    return found;
}

static void detect_apache_access_log(app_options_t* opts) {
    if (!opts) return;
    opts->apache_access_log[0] = '\0';
    opts->apache_http_flood = false;

    const char* env = getenv("NETSKYMONITOR_APACHE_ACCESS_LOG");
    if (env && env[0] && file_exists(env)) {
        snprintf(opts->apache_access_log, sizeof(opts->apache_access_log), "%s", env);
        opts->apache_http_flood = true;
        return;
    }

    const char* candidates[] = {
        "/var/log/apache2/access.log",   // Debian/Ubuntu
        "/var/log/httpd/access_log",     // RHEL/CentOS
        "/var/log/httpd/access.log",     // sometimes
        NULL
    };
    for (int i=0; candidates[i]; i++) {
        if (file_exists(candidates[i])) {
            snprintf(opts->apache_access_log, sizeof(opts->apache_access_log), "%s", candidates[i]);
            opts->apache_http_flood = true;
            return;
        }
    }
}

static void detect_ssh_auth_log(app_options_t* opts) {
    if (!opts) return;
    opts->ssh_auth_log[0] = '\0';
    opts->ssh_bruteforce = false;

    const char* env = getenv("NETSKYMONITOR_SSH_AUTH_LOG");
    // Allow overriding the source.
    // - File path: /var/log/auth.log
    // - Journald:  "journal:ssh" or "journal:sshd" (unit name)
    if (env && env[0]) {
        if (strncmp(env, "journal:", 8) == 0) {
            snprintf(opts->ssh_auth_log, sizeof(opts->ssh_auth_log), "%s", env);
            opts->ssh_bruteforce = true;
            return;
        }
        if (file_exists(env)) {
            snprintf(opts->ssh_auth_log, sizeof(opts->ssh_auth_log), "%s", env);
            opts->ssh_bruteforce = true;
            return;
        }
    }

    const char* candidates[] = {
        "/var/log/auth.log",   // Debian/Ubuntu
        "/var/log/secure",     // RHEL/CentOS
        NULL
    };
    for (int i=0; candidates[i]; i++) {
        if (file_exists(candidates[i])) {
            // Heuristic: if the file exists but is empty, prefer journald fallback.
            // This helps on systems where sshd logs only to journald and rsyslog isn't writing auth.log.
            struct stat sb;
            if (stat(candidates[i], &sb) == 0 && sb.st_size == 0) {
                continue;
            }
            // Heuristic: if the file doesn't appear to contain any sshd activity,
            // it is likely that sshd is logging only to journald.
            if (!file_has_ssh_activity(candidates[i])) {
                continue;
            }
            snprintf(opts->ssh_auth_log, sizeof(opts->ssh_auth_log), "%s", candidates[i]);
            opts->ssh_bruteforce = true;
            return;
        }
    }

    // Fallback: on some systems sshd logs are only in journald.
    // Prefer the unit name that exists on the host.
    const char* unit = "ssh";
    if (!file_exists("/lib/systemd/system/ssh.service") &&
        !file_exists("/usr/lib/systemd/system/ssh.service") &&
        !file_exists("/etc/systemd/system/ssh.service")) {
        // Common on RHEL-like systems
        if (file_exists("/lib/systemd/system/sshd.service") ||
            file_exists("/usr/lib/systemd/system/sshd.service") ||
            file_exists("/etc/systemd/system/sshd.service")) {
            unit = "sshd";
        }
    }
    char jsrc[64];
    snprintf(jsrc, sizeof(jsrc), "journal:%s", unit);
    snprintf(opts->ssh_auth_log, sizeof(opts->ssh_auth_log), "%s", jsrc);
    opts->ssh_bruteforce = true;
}

static void start_web_dashboard(const char* jsonl_path) {
    // Best-effort: if dashboard exists, spawn it in background and open browser.
    if (!file_exists("dashboard/app.py")) return;

    // Dashboard port: keep in sync with dashboard/app.py.
    const char* env_port = getenv("NETSKY_DASH_PORT");
    int port = 5001;
    if (env_port && env_port[0]) {
        char* end = NULL;
        long p = strtol(env_port, &end, 10);
        if (end != env_port && *end == '\0' && p > 0 && p < 65536) port = (int)p;
    }
    char port_buf[16];
    snprintf(port_buf, sizeof(port_buf), "%d", port);

    pid_t pid = fork();
    if (pid != 0) {
        // parent continues (or fork failed)
    } else {
        // child: detach and exec python
        (void)setsid();
        int fd = open("/tmp/netskymonitor_dashboard.log", O_CREAT|O_WRONLY|O_APPEND, 0644);
        if (fd >= 0) {
            dup2(fd, STDOUT_FILENO);
            dup2(fd, STDERR_FILENO);
            close(fd);
        }
        // app.py reads configuration from environment (NETSKY_JSONL/NETSKY_DASH_*).
        setenv("NETSKY_JSONL", jsonl_path, 1);
        setenv("NETSKY_DASH_HOST", "127.0.0.1", 1);
        setenv("NETSKY_DASH_PORT", port_buf, 1);
        execlp("python3", "python3", "dashboard/launch.py", (char*)NULL);
        _exit(0);
    }

    // Open browser as the non-root user when possible.
    pid_t pid2 = fork();
    if (pid2 != 0) return;
    (void)setsid();
    usleep(800 * 1000); // small delay so Flask is up

    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/", port);
    const char* sudo_user = getenv("SUDO_USER");
    if (sudo_user && sudo_user[0] && strcmp(sudo_user, "root") != 0) {
        char cmd[512];
        snprintf(cmd, sizeof(cmd), "xdg-open '%s' >/dev/null 2>&1 || gio open '%s' >/dev/null 2>&1", url, url);
        execlp("su", "su", "-s", "/bin/sh", "-c", cmd, sudo_user, (char*)NULL);
        _exit(0);
    }
    execlp("xdg-open", "xdg-open", url, (char*)NULL);
    execlp("gio", "gio", "open", url, (char*)NULL);
    _exit(0);
}

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

typedef struct {
    logger_t* logger;
    geo_ctx_t* geo;
    app_options_t* opts;
} done_ctx_t;

typedef struct {
    scanner_t* scanner;
    done_ctx_t* dctx;
    volatile sig_atomic_t* stop_flag;
} expire_thread_ctx_t;

// Forward declaration (used by expire_thread)
static void on_scan_done(const scan_event_t* base, void* user);

static void* expire_thread(void* arg) {
    expire_thread_ctx_t* ctx = (expire_thread_ctx_t*)arg;
    while (!*(ctx->stop_flag)) {
        time_t now = time(NULL);
        // Session considered ended after a short inactivity window.
        // Lowering this improves UI "freshness" (Log eventi / Ultimi IP)
        // because events are emitted sooner after activity stops.
        // HIGH/CRITICAL are still emitted even faster inside scanner_expire().
        scanner_expire(ctx->scanner, now, 4, on_scan_done, ctx->dctx);
        usleep(250 * 1000);
    }
    return NULL;
}

static void on_scan_done(const scan_event_t* base, void* user) {
    done_ctx_t* ctx = (done_ctx_t*)user;
    scan_event_t ev = *base;

    // Reverse DNS (best effort)
    (void)reverse_dns(ev.ip, ev.hostname, sizeof(ev.hostname));

    // Geo lookup (offline MMDB)
    if (ctx->geo && ctx->opts->geo_enabled) {
        geo_lookup_ip(ctx->geo, ev.ip, &ev);
        if (ev.destination_ip[0]) {
            scan_event_t target = {0};
            if (geo_lookup_ip(ctx->geo, ev.destination_ip, &target)) {
                snprintf(ev.destination_city, sizeof(ev.destination_city), "%s", target.city);
                snprintf(ev.destination_country, sizeof(ev.destination_country), "%s", target.country);
                ev.destination_latitude = target.latitude;
                ev.destination_longitude = target.longitude;
                ev.destination_radius_km = target.accuracy_radius_km;
            }
        }
    }

    logger_push_event(ctx->logger, &ev);

    if (ctx->opts->sound && (ev.risk == RISK_HIGH || ev.risk == RISK_CRITICAL)) {
        // terminal bell
        fputc('\a', stdout);
        fputc('\a', stderr);
        fflush(stdout);
    }
}

int main(int argc, char** argv) {
    const char* mmdb_path = "./GeoLite2-City.mmdb";
    const char* out_jsonl = "netskymonitor_events.jsonl";
    const char* ifname_override = NULL;

    // If enabled, the JSONL output is truncated at startup so the dashboard
    // starts "fresh" on every run.
    bool truncate_jsonl = false;

    // Web dashboard is now OPT-IN.
    bool headless = false;
    bool web = false;
    bool no_web = false; // legacy override
    for (int i=1;i<argc;i++) {
        if (strcmp(argv[i], "--mmdb") == 0 && i+1<argc) {
            mmdb_path = argv[++i];
        } else if (strcmp(argv[i], "--iface") == 0 && i+1<argc) {
            ifname_override = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i+1<argc) {
            out_jsonl = argv[++i];
        } else if (strcmp(argv[i], "--reset-json") == 0 || strcmp(argv[i], "--truncate-json") == 0) {
            truncate_jsonl = true;
        } else if (strcmp(argv[i], "--headless") == 0) {
            headless = true;
        } else if (strcmp(argv[i], "--no-web") == 0) {
            no_web = true;
        } else if (strcmp(argv[i], "--web") == 0) {
            web = true;
        } else if (strcmp(argv[i], "--help") == 0) {
            printf("NetSkyMonitor %s\n\n", NSM_VERSION);
            printf("Usage: %s [--mmdb GeoLite2-City.mmdb] [--iface IFNAME] [--out events.jsonl] [--reset-json] [--web] [--no-web] [--headless]\n", argv[0]);
            printf("Run as root (or with CAP_NET_RAW/CAP_NET_ADMIN) to capture packets.\n");
            printf("--iface: force the capture interface instead of auto-detecting the default route.\n");
            printf("--headless: run the collector without a terminal or browser.\n");
            printf("Web dashboard is opt-in: use --web or press F9 inside the UI.\n");
            printf("--reset-json / --truncate-json: truncate the JSONL output at startup (fresh dashboard).\n");
            return 0;
        }
    }

    if (headless && web && !no_web) {
        fprintf(stderr, "Avvia la dashboard separatamente in modalità headless.\n");
        return 2;
    }
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    app_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.geo_enabled = true;
    opts.paused = false;
    opts.sound = true;
    // Capture both LAN and public sources by default.
    opts.monitor_private = true;
    opts.monitor_public = true;
    // Default requested: logging HIGH (lower false positives)
    opts.log_level = LOG_HIGH;

    // Default requested: all ATTACK TYPE selected (view-only filter).
    // This keeps the CLI/TUI aligned with the dashboard categories.
    opts.event_type_mask = EVT_MASK_ALL;

    // Optional: keep "Ultimi IP" ultra fresh by including live active sessions.
    // Default OFF to preserve the classic "recent emitted" semantics.
    opts.realtime_latest_ips = false;

    if (headless) opts.sound = false;
    // Optional: detect Apache access log for HTTP Flood detection.
    // Can be overridden via NETSKYMONITOR_APACHE_ACCESS_LOG.
    detect_apache_access_log(&opts);

    // Optional: detect SSH auth log for SSH brute force detection.
    // Can be overridden via NETSKYMONITOR_SSH_AUTH_LOG.
    detect_ssh_auth_log(&opts);

    if (ifname_override && ifname_override[0]) {
        snprintf(opts.ifname, sizeof(opts.ifname), "%s", ifname_override);
    } else {
        if (!get_default_interface(opts.ifname, sizeof(opts.ifname))) {
            fprintf(stderr, "Errore: impossibile rilevare l'interfaccia di default (default route). Usa --iface IFNAME.\n");
            return 1;
        }
    }
    if (!get_interface_ipv4(opts.ifname, opts.if_ip, sizeof(opts.if_ip))) {
        snprintf(opts.if_ip, sizeof(opts.if_ip), "?");
    }

    // Best-effort public IP (will show '?' if offline or blocked)
    if (!headless && get_public_ip(opts.public_ip, sizeof(opts.public_ip)) != 0) {
        snprintf(opts.public_ip, sizeof(opts.public_ip), "?");
    }

    // Geo init (optional)
    geo_ctx_t* geo = geo_init(mmdb_path);
    if (!geo) {
        opts.geo_enabled = false;
    }

    scanner_t* scanner = scanner_create();
    if (!scanner) {
        fprintf(stderr, "Errore: scanner_create fallita.\n");
        geo_free(geo);
        return 1;
    }

    // Optional: reset JSONL output so a reboot/restart does not keep showing
    // historical entries on the dashboard.
    const char* env_reset = getenv("NETSKYMONITOR_RESET_JSON");
    if (env_reset && (strcmp(env_reset, "1") == 0 || strcasecmp(env_reset, "true") == 0)) {
        truncate_jsonl = true;
    }
    if (truncate_jsonl && out_jsonl && out_jsonl[0]) {
        FILE* tf = fopen(out_jsonl, "w");
        if (tf) {
            fclose(tf);
        } else {
            fprintf(stderr, "Warning: impossibile truncare %s (permessi?). Continuo in append.\n", out_jsonl);
        }
    }

    logger_t* logger = logger_create(out_jsonl);
    if (!logger) {
        fprintf(stderr, "Errore: logger_create fallita.\n");
        scanner_destroy(scanner);
        geo_free(geo);
        return 1;
    }

    // Default requested: show only CRITICAL+HIGH risk events at startup
    // UI-only risk filter (logger stores everything). Start with ALL so nothing "disappears".
    // Default UI view: show only CRITICAL + HIGH.
    // (We still store/log ALL events; the mask is view-only.)
    logger_set_risk_mask(logger, (RISK_MASK_CRITICAL | RISK_MASK_HIGH));
    logger_set_type_mask(logger, opts.event_type_mask);

    if (web && !no_web) {
        start_web_dashboard(out_jsonl);
    }

    capture_t* cap = capture_start(opts.ifname, scanner);
    if (!cap) {
        fprintf(stderr, "Errore: capture_start fallita su %s: %s\n", opts.ifname, capture_last_error());
        logger_destroy(logger);
        scanner_destroy(scanner);
        geo_free(geo);
        return 1;
    }

    // Apply initial filtering preference
    capture_set_monitor_private(cap, opts.monitor_private);
    capture_set_monitor_public(cap, opts.monitor_public);

    done_ctx_t dctx = { .logger = logger, .geo = geo, .opts = &opts };

    ui_t* ui = headless ? NULL : ui_create_with_geo(&opts, scanner, logger, cap, geo);
    if (!headless && !ui) {
        fprintf(stderr, "Errore: ui_create fallita.\n");
        capture_stop(cap);
        logger_destroy(logger);
        scanner_destroy(scanner);
        geo_free(geo);
        return 1;
    }

    // Start expirer thread (finalizes scan sessions after inactivity)
    pthread_t exp_th;
    expire_thread_ctx_t exctx = { .scanner = scanner, .dctx = &dctx, .stop_flag = &g_stop };
    if (pthread_create(&exp_th, NULL, expire_thread, &exctx) != 0) {
        fprintf(stderr, "Errore: impossibile avviare thread di expirazione.\n");
        if (ui) ui_destroy(ui);
        capture_stop(cap);
        logger_destroy(logger);
        scanner_destroy(scanner);
        geo_free(geo);
        return 1;
    }

    // Start Apache HTTP flood monitor (best-effort).
    pthread_t apache_th;
    bool apache_started = false;
    if (opts.apache_access_log[0]) {
        apache_monitor_ctx_t actx = { .logger = logger, .geo = geo, .opts = &opts, .stop_flag = &g_stop };
        if (apache_monitor_start(&apache_th, &actx) == 0) {
            apache_started = true;
        }
    }

    // Start SSH brute force monitor (best-effort).
    pthread_t ssh_th;
    bool ssh_started = false;
    if (opts.ssh_auth_log[0]) {
        ssh_monitor_ctx_t sctx = { .logger = logger, .geo = geo, .opts = &opts, .stop_flag = &g_stop };
        if (ssh_monitor_start(&ssh_th, &sctx) == 0) {
            ssh_started = true;
        }
    }

    if (headless) {
        fprintf(stderr, "NetSkyMonitor %s: %s -> %s\n", NSM_VERSION, opts.ifname, out_jsonl);
        while (!g_stop) sleep(1);
    } else {
        ui_run(ui);
    }

    // Stop
    g_stop = 1;
    pthread_join(exp_th, NULL);
    if (apache_started) pthread_join(apache_th, NULL);
    if (ssh_started) pthread_join(ssh_th, NULL);
    if (ui) ui_destroy(ui);
    capture_stop(cap);
    logger_destroy(logger);
    scanner_destroy(scanner);
    geo_free(geo);
    return 0;
}
