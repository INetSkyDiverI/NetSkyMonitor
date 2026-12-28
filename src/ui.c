#include "ui.h"
#include "util.h"


#ifndef NSM_UNUSED
#  if defined(__GNUC__) || defined(__clang__)
#    define NSM_UNUSED __attribute__((unused))
#  else
#    define NSM_UNUSED
#  endif
#endif

#if __has_include(<ncursesw/ncurses.h>)
#  include <ncursesw/ncurses.h>
#elif __has_include(<ncurses.h>)
#  include <ncurses.h>
#else
#  error "ncurses headers not found (install libncursesw5-dev or ncurses-devel)"
#endif
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/ioctl.h>

#include <errno.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>

// Dashboard port helper (kept in sync with dashboard/app.py defaults).
static int get_dashboard_port(void) {
    const char* env = getenv("NETSKY_DASH_PORT");
    if (!env || !env[0]) return 5001;
    char* end = NULL;
    long p = strtol(env, &end, 10);
    if (end == env || *end != '\0' || p < 1 || p > 65535) return 5001;
    return (int)p;
}

// Forward declarations (C11 forbids implicit function declarations).
static volatile sig_atomic_t g_need_resize = 0;
static void on_winch(int s) { (void)s; g_need_resize = 1; }

/*
 * IMPORTANT: do NOT call ncurses functions from signal handlers.
 *
 * Some terminal emulators (e.g. Terminator/VTE) can deliver SIGWINCH in quick
 * succession during minimize/restore. Calling non-async-signal-safe functions
 * like refresh()/clear()/endwin() inside handlers may intermittently crash.
 *
 * We therefore only set flags in handlers and do all ncurses work in the main
 * UI loop.
 */

static volatile sig_atomic_t g_need_full_redraw = 0;
static void on_cont(int s) { (void)s; g_need_full_redraw = 1; g_need_resize = 1; }



__attribute__((unused)) static void draw_terminal_too_small_overlay(void) {
    // Draw a minimal message when the terminal is too small (or minimized) to render full UI.
    // Keep this function conservative: use only stdscr ops and avoid window allocations.
    int h = LINES;
    int w = COLS;
    if (h <= 0 || w <= 0) return;

    // Clear screen safely.
    erase();

    const char* msg1 = "NetSkyMonitor TUI";
    const char* msg2 = "Terminale troppo piccolo (o minimizzato)";
    const char* msg3 = "Ridimensiona la finestra per continuare";

    int y = h / 2 - 1;
    if (y < 0) y = 0;

    // Center helper
    int x1 = (w - (int)strlen(msg1)) / 2; if (x1 < 0) x1 = 0;
    int x2 = (w - (int)strlen(msg2)) / 2; if (x2 < 0) x2 = 0;
    int x3 = (w - (int)strlen(msg3)) / 2; if (x3 < 0) x3 = 0;

    if (h > 0) mvaddnstr(y,   x1, msg1, w);
    if (h > 1) mvaddnstr(y+1, x2, msg2, w);
    if (h > 2) mvaddnstr(y+2, x3, msg3, w);

    // Hint for quit if space allows
    if (h > 4) {
        const char* hint = "Premi Q per uscire";
        int xh = (w - (int)strlen(hint)) / 2; if (xh < 0) xh = 0;
        mvaddnstr(y+4, xh, hint, w);
    }

    refresh();
}

static int popup_getch(WINDOW* win);
static void popup_center(const char* title, const char** lines, size_t nlines);


#define MAX_ACTIVE_SHOW 64
#define SNAP_LINE_LEN 512

struct ui {
    app_options_t* opts;
    scanner_t* scanner;
    logger_t* logger;
    capture_t* cap;
    geo_ctx_t* geo; // optional, for enriching derived events (F8)

    size_t scroll;

    WINDOW* w_banner;
    WINDOW* w_setup;
    WINDOW* w_left;
    WINDOW* w_right;
    WINDOW* w_bottom;

    int term_w;
    int term_h;

    // Persistent snapshot buffers to avoid calloc/free every refresh.
    char* snap_left;
    size_t snap_left_cap_lines;

    char* snap_bottom;
    size_t snap_bottom_cap_lines;

    // Change trackers to skip unnecessary redraw work.
    uint64_t last_recent_gen;
    uint64_t last_events_gen;
    uint8_t  last_risk_mask;
    uint8_t  last_type_mask;
    size_t   last_scroll;
    bool     force_redraw;

    // Alert UX (HIGH/CRITICAL fast-path)
    time_t   last_alert_ts;
    risk_level_t last_alert_risk;
    time_t   alert_badge_until;     // show ALERT badge in banner until this time
    time_t   fast_refresh_until;    // temporarily reduce UI sleep after alerts
    bool     alert_lock_enabled;    // auto-focus behavior (CRITICAL resets scroll)

    // Footer "function key" clickable areas (mouse support).
    struct {
        int key;   // KEY_F(n)
        int x1;    // inclusive, screen coordinates
        int x2;    // inclusive, screen coordinates
        int y;     // screen coordinate
    } footer_btn[16];
    int footer_btn_n;
};

static void ensure_snap_buf(char** buf, size_t* cap_lines, size_t need_lines) {
    if (!buf || !cap_lines) return;
    if (need_lines == 0) need_lines = 1;
    if (*cap_lines >= need_lines && *buf) return;
    size_t new_cap = (*cap_lines == 0) ? need_lines : *cap_lines;
    while (new_cap < need_lines) new_cap *= 2;
    char* tmp = (char*)realloc(*buf, new_cap * SNAP_LINE_LEN);
    if (!tmp) return; // best-effort; caller will handle NULL
    *buf = tmp;
    *cap_lines = new_cap;
}

static int file_exists(const char* path) {
    if (!path) return 0;
    return access(path, F_OK) == 0;
}

// Draw a simple vertical scrollbar inside a boxed ncurses window.
// - top: first content row (inside the border)
// - height: number of content rows
// - x: column inside the border (typically w-2)
// The thumb position is based on (offset/total) and its size on (shown/total).
static void draw_scrollbar(WINDOW* win,
                           int top,
                           int height,
                           size_t total,
                           size_t offset,
                           size_t shown,
                           int x) {
    if (!win) return;
    if (height <= 0) return;
    if (x <= 0) return;
    if (total == 0) return;
    if (shown == 0) shown = 1;
    if (total <= shown) return; // no scrollbar needed

    // Clamp.
    if (offset > total) offset = total;
    if (shown > total) shown = total;
    size_t max_off = (total > shown) ? (total - shown) : 0;
    if (offset > max_off) offset = max_off;

    // Track.
    for (int r = 0; r < height; r++) {
        mvwaddch(win, top + r, x, ACS_VLINE);
    }

    // Thumb size and position.
    int thumb = (int)((height * (double)shown) / (double)total);
    if (thumb < 1) thumb = 1;
    if (thumb > height) thumb = height;

    int track_space = height - thumb;
    int thumb_top = 0;
    if (track_space > 0 && max_off > 0) {
        thumb_top = (int)((track_space * (double)offset) / (double)max_off);
        if (thumb_top < 0) thumb_top = 0;
        if (thumb_top > track_space) thumb_top = track_space;
    }

    for (int r = 0; r < thumb; r++) {
        mvwaddch(win, top + thumb_top + r, x, ACS_CKBOARD);
    }
}

// Read a key from a popup window, treating ESC as "close" even on terminals where
// ESC is also a prefix for other sequences.
//
// Implementation detail:
// - We read the first byte normally.
// - If it's ESC, we briefly probe for another byte. If none arrives, it's a standalone
//   ESC and we close the popup.
// - If another byte arrives, we push it back and also push back ESC by returning ERR,
//   letting ncurses' keypad decoding consume the sequence on the next read.
static int popup_getch(WINDOW* win) {
    int ch = wgetch(win);
    if (ch != 27) return ch;

    // Probe briefly for an ESC-prefixed sequence.
    wtimeout(win, 50);
    int next = wgetch(win);
    wtimeout(win, -1);

    if (next == ERR) {
        return 27; // standalone ESC
    }

    // Part of a sequence: push back the extra byte and also push back ESC by
    // telling the caller to retry.
    ungetch(next);
    ungetch(27);
    return ERR;
}

static void start_dashboard_server_if_possible(const char* jsonl_path) {
    if (!jsonl_path || !jsonl_path[0]) return;
    if (!file_exists("dashboard/app.py")) return;

    // Dashboard port/host: keep in sync with dashboard/app.py.
    // app.py reads NETSKY_DASH_PORT/NETSKY_DASH_HOST (defaults to 5001 / 0.0.0.0).
    // The old code hardcoded 8080 and passed "--port" args which app.py ignores.
    const char* env_host = getenv("NETSKY_DASH_HOST");
    const char* dash_host = (env_host && env_host[0]) ? env_host : "127.0.0.1";
    char dash_port[16];
    snprintf(dash_port, sizeof(dash_port), "%d", get_dashboard_port());

    // Best-effort: spawn in background (no auto-open).
    pid_t pid = fork();
    if (pid != 0) return;
    (void)setsid();
    int fd = open("/tmp/netskymonitor_dashboard.log", O_CREAT|O_WRONLY|O_APPEND, 0644);
    if (fd >= 0) {
        dup2(fd, STDOUT_FILENO);
        dup2(fd, STDERR_FILENO);
        close(fd);
    }
    // Provide config via environment (what app.py actually uses).
    setenv("NETSKY_JSONL", jsonl_path, 1);
    setenv("NETSKY_DASH_PORT", dash_port, 1);
    setenv("NETSKY_DASH_HOST", dash_host, 1);
    execlp("python3", "python3", "dashboard/launch.py", (char*)NULL);
    _exit(0);
}

static int tcp_connect_timeout(const char* ip, int port, int timeout_ms) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return 0;

    int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) { close(s); return 0; }
    if (fcntl(s, F_SETFL, flags | O_NONBLOCK) < 0) { close(s); return 0; }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) { close(s); return 0; }

    int rc = connect(s, (struct sockaddr*)&addr, sizeof(addr));
    if (rc == 0) { close(s); return 1; }
    if (errno != EINPROGRESS) { close(s); return 0; }

    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET(s, &wfds);

    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    rc = select(s + 1, NULL, &wfds, NULL, &tv);
    if (rc <= 0) { close(s); return 0; }

    int so_error = 0;
    socklen_t len = sizeof(so_error);
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, &so_error, &len) < 0) { close(s); return 0; }

    close(s);
    return (so_error == 0) ? 1 : 0;
}

static int is_dashboard_up_ms(int port, int timeout_ms) {
    return tcp_connect_timeout("127.0.0.1", port, timeout_ms);
}

static void open_dashboard_web(struct ui* ui, const char* jsonl_path) {
    // Ensure we fully repaint the TUI after this action (popups + spawning a
    // browser can leave partially-drawn artifacts on some terminals).
    if (ui) {
        clearok(stdscr, TRUE);
        ui->force_redraw = true;
    }
    // Start server if not already running (best-effort).
    start_dashboard_server_if_possible(jsonl_path);

    // Use the IPv4 loopback explicitly to avoid systems where "localhost"
    // resolves to IPv6 (::1) while the dashboard is bound on IPv4 only.
    int port = get_dashboard_port();
    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/", port);

    // Over SSH (or without a graphical session), don't try to open a browser.
    const bool has_gui = (getenv("DISPLAY") && getenv("DISPLAY")[0]) || (getenv("WAYLAND_DISPLAY") && getenv("WAYLAND_DISPLAY")[0]);
    const bool is_ssh = (getenv("SSH_CONNECTION") && getenv("SSH_CONNECTION")[0]) || (getenv("SSH_TTY") && getenv("SSH_TTY")[0]);

    if (!has_gui || is_ssh) {
        char pf[128];
        snprintf(pf, sizeof(pf), "  ssh -L %d:127.0.0.1:%d <utente>@<host>", port, port);
        const char* msg[] = {
            "Dashboard avviata (best-effort) su:",
            url,
            "",
            "Se sei in SSH, usa un port-forward:",
            pf,
            "e poi apri il link dal tuo browser locale.",
            "",
        };
        popup_center("WEB", msg, sizeof(msg)/sizeof(msg[0]));
        if (ui) {
            clearok(stdscr, TRUE);
            ui->force_redraw = true;
        }
        return;
    }


    // Only open the browser if the dashboard is actually reachable.
    // Give it a reasonable grace period: first run can take longer
    // (venv not warm, cache build, template compile, slow disks, etc.).
    int up = 0;
    for (int i = 0; i < 50; i++) { // ~10s max
        if (is_dashboard_up_ms(port, 200)) { up = 1; break; }
        usleep(200 * 1000);
    }
if (!up) {
    const char* msg[] = {
        "Dashboard non raggiungibile su:",
        url,
        "",
        "Non sembra essersi avviata correttamente.",
        "Controlla i log:",
        "  /tmp/netskymonitor_dashboard.log",
        "",
        "Suggerimenti:",
        "- verifica python3 + dipendenze (Flask)",
        "- prova: ./scripts/run_dashboard.sh",
        "",
    };
    popup_center("WEB", msg, sizeof(msg)/sizeof(msg[0]));
    if (ui) {
        clearok(stdscr, TRUE);
        ui->force_redraw = true;
    }
    return;
}

    // Try to open a browser.
    pid_t pid = fork();
    if (pid != 0) return; // parent returns immediately
    (void)setsid();

    usleep(700 * 1000);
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

// ncurses color pairs
#define CP_RISK_LOW    1
#define CP_RISK_MEDIUM 2
#define CP_RISK_HIGH   3
#define CP_STATUS_ON   4
#define CP_STATUS_OFF  5

// Attack type color pairs (visual hint at a glance)
#define CP_TYPE_SCAN   6
#define CP_TYPE_DDOS   7
#define CP_TYPE_HTTP   8

static int type_color_pair_from_scan_type(const char* scan_type) {
    const char* s = (scan_type ? scan_type : "");
    // HTTP Flood must win over generic "flood".
    if (strstr(s, "HTTP_FLOOD") || strstr(s, "Http_Flood") || strstr(s, "http_flood") ||
        ((strstr(s, "HTTP") || strstr(s, "http")) && (strstr(s, "FLOOD") || strstr(s, "flood")))) {
        return CP_TYPE_HTTP;
    }
    // DDoS (include common variants)
    if (strstr(s, "DDOS") || strstr(s, "DDoS") || strstr(s, "ddos") ||
        strstr(s, "DOS")  || strstr(s, "DoS")  || strstr(s, "dos")  ||
        strstr(s, "SYN flood") || strstr(s, "UDP flood") || strstr(s, "ICMP flood") ||
        strstr(s, "amplif") || strstr(s, "Amplif") ||
        (strstr(s, "flood") || strstr(s, "FLOOD"))) {
        return CP_TYPE_DDOS;
    }
    // Default: treat as scan/recon.
    return CP_TYPE_SCAN;
}

static NSM_UNUSED int line_color_pair(const char* line) {
    if (!line) return 0;
    // If the line has an explicit TYPE, color by attack type to make it obvious at a glance.
    // Keep risk colors for HIGH/CRITICAL (they must stay the most prominent).
    if (strstr(line, "RISK:CRITICAL") || strstr(line, "RISK:HIGH")) return CP_RISK_HIGH;
    const char* tp = strstr(line, "TYPE:");
    if (tp) {
        tp += 5;
        char tbuf[64];
        size_t j = 0;
        while (*tp && *tp != ' ' && *tp != '\t' && j + 1 < sizeof(tbuf)) {
            tbuf[j++] = *tp++;
        }
        tbuf[j] = '\0';
        return type_color_pair_from_scan_type(tbuf);
    }
    if (strstr(line, "RISK:MEDIUM")) return CP_RISK_MEDIUM;
    if (strstr(line, "RISK:LOW")) return CP_RISK_LOW;
    return 0;
}

static int risk_color_pair(risk_level_t r) {
    switch (r) {
        case RISK_LOW: return CP_RISK_LOW;
        case RISK_MEDIUM: return CP_RISK_MEDIUM;
        case RISK_HIGH:
        case RISK_CRITICAL: return CP_RISK_HIGH;
        default: return 0;
    }
}

// Rank used for ordering the "active IPs" list in the right panel.
// Explicit mapping keeps the UX stable even if enum values ever change.
static inline int risk_rank_active(risk_level_t r) {
    switch (r) {
        case RISK_CRITICAL: return 4;
        case RISK_HIGH:     return 3;
        case RISK_MEDIUM:   return 2;
        case RISK_LOW:      return 1;
        default:            return 0;
    }
}

// Return true if the formatted log line contains a risk that matches the
// selected mask (F4 RISK TYPE).
static bool riskline_matches_mask(const char* line, uint8_t mask) {
    if (!line) return false;
    if ((mask & RISK_MASK_ALL) == RISK_MASK_ALL) return true;
    if (strstr(line, "RISK:CRITICAL")) return (mask & RISK_MASK_CRITICAL) != 0;
    if (strstr(line, "RISK:HIGH"))     return (mask & RISK_MASK_HIGH) != 0;
    if (strstr(line, "RISK:MEDIUM"))   return (mask & RISK_MASK_MEDIUM) != 0;
    if (strstr(line, "RISK:LOW"))      return (mask & RISK_MASK_LOW) != 0;
    return false;
}

// Extract source IP from a "recent" line formatted like:
// "YYYY-MM-DD HH:MM:SS  <ip>  RISK:..."
static void recentline_extract_ip(const char* line, char* out_ip, size_t out_len) {
    if (!out_ip || out_len == 0) return;
    out_ip[0] = '\0';
    if (!line) return;

    char d[32], t[32], ip[64];
    d[0] = t[0] = ip[0] = '\0';
    if (sscanf(line, "%31s %31s %63s", d, t, ip) == 3) {
        snprintf(out_ip, out_len, "%s", ip);
    }
}

static bool ip_list_contains(char ips[][64], size_t n, const char* ip) {
    if (!ip || !*ip) return false;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(ips[i], ip) == 0) return true;
    }
    return false;
}

static void mvwprintw_riskline(WINDOW* w, int y, int x, int maxw, const char* line) {
    if (!w || maxw <= 0) return;
    const char* s = line ? line : "";

    // Risk coloring: whole line.
    // - CRITICAL/HIGH: red (most prominent)
    // - MEDIUM: yellow
    // - LOW: green
    if ((strstr(s, "RISK:CRITICAL") || strstr(s, "RISK:HIGH")) && has_colors()) {
        wattron(w, COLOR_PAIR(CP_RISK_HIGH));
        mvwaddnstr(w, y, x, s, maxw);
        wattroff(w, COLOR_PAIR(CP_RISK_HIGH));
        return;
    }

    int risk_cp = 0;
    if (has_colors()) {
        if (strstr(s, "RISK:MEDIUM")) risk_cp = CP_RISK_MEDIUM;
        else if (strstr(s, "RISK:LOW")) risk_cp = CP_RISK_LOW;
    }

    // Print line (optionally risk-colored), then (if present) color only the "TYPE:..." segment.
    if (risk_cp) wattron(w, COLOR_PAIR(risk_cp));
    mvwaddnstr(w, y, x, s, maxw);
    if (risk_cp) wattroff(w, COLOR_PAIR(risk_cp));

    const char* tp = strstr(s, "TYPE:");
    if (!tp || !has_colors()) return;

    // TYPE token start index within the line
    ptrdiff_t start = tp - s;
    if (start < 0 || start >= maxw) return;

    // Extract the type value right after "TYPE:" (until whitespace)
    const char* v = tp + 5;
    char tbuf[64];
    size_t j = 0;
    while (*v && *v != ' ' && *v != '\t' && j + 1 < sizeof(tbuf)) {
        tbuf[j++] = *v++;
    }
    tbuf[j] = '\0';

    int cp = type_color_pair_from_scan_type(tbuf);
    if (cp == 0) return;

    // Color "TYPE:<value>" (label + value) only.
    int seg_len = 5 + (int)j;
    int avail = maxw - (int)start;
    if (seg_len > avail) seg_len = avail;
    wattron(w, COLOR_PAIR(cp));
    mvwaddnstr(w, y, x + (int)start, tp, seg_len);
    wattroff(w, COLOR_PAIR(cp));
}


// Safe clipped printing: formats to a buffer and writes at most maxw chars.
// Prevents mvwprintw overflows/truncation warnings and keeps layout stable on resize.
static void mvwprintw_clip(WINDOW* w, int y, int x, int maxw, const char* fmt, ...) {
    if (!w || maxw <= 0) return;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    // Clip to available width
    mvwaddnstr(w, y, x, buf, maxw);
}

// Query terminal size via ioctl (more reliable than getmaxyx alone right after SIGWINCH)
static int term_size_ioctl(int* out_h, int* out_w) {
    if (!out_h || !out_w) return 0;
    struct winsize ws;
    /*
     * IMPORTANT (Terminator/VTE minimize safety):
     * During minimize/restore some emulators report 0x0 via TIOCGWINSZ while
     * ncurses' internal LINES/COLS (and getmaxyx) may still show the previous
     * size. Falling back to getmaxyx in that case makes us draw into a
     * "phantom" screen and can crash ncurses.
     *
     * Therefore:
     * - If ioctl succeeds, we always trust its values (even if 0).
     * - Only if ioctl fails do we fall back to getmaxyx.
     */
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
        *out_h = (int)ws.ws_row; // may be 0 when minimized
        *out_w = (int)ws.ws_col;
        return 1;
    }

    getmaxyx(stdscr, *out_h, *out_w);
    return 0;
}
static void panel_frame(WINDOW *w) {
    if (has_colors()) wattron(w, COLOR_PAIR(CP_TYPE_SCAN));
    box(w, 0, 0);
    if (has_colors()) wattroff(w, COLOR_PAIR(CP_TYPE_SCAN));
}

// Draw a bordered box with a centered title on the top border.
static NSM_UNUSED void draw_box_title(WINDOW* w, const char* title) {
    panel_frame(w);
    if (!title) return;
    int h, wcols;
    getmaxyx(w, h, wcols);
    (void)h;

    char buf[256];
    snprintf(buf, sizeof(buf), " %s ", title);
    int len = (int)strlen(buf);
    int x = (wcols - len) / 2;
    if (x < 2) x = 2;
    wattron(w, A_BOLD);
    mvwprintw_clip(w, 0, x, (wcols - 2 - x), "%s", buf);
    wattroff(w, A_BOLD);
}

// Same as draw_box_title(), but left-aligned (requested for the Setup box).
static void draw_box_title_left(WINDOW* w, const char* title) {
    panel_frame(w);
    if (!title) return;
    wattron(w, A_BOLD);
    mvwprintw(w, 0, 2, " %s ", title);
    wattroff(w, A_BOLD);
}

static int banner_print_onoff(WINDOW* w, int y, int x, const char* label, bool on) {
    mvwprintw(w, y, x, "%s: ", label);
    x += (int)strlen(label) + 2;
    int cp = on ? CP_STATUS_ON : CP_STATUS_OFF;
    if (has_colors()) wattron(w, COLOR_PAIR(cp));
    mvwprintw(w, y, x, "%s", on ? "ON" : "OFF");
    if (has_colors()) wattroff(w, COLOR_PAIR(cp));
    x += (int)strlen(on ? "ON" : "OFF");
    mvwprintw(w, y, x, "  ");
    return x + 2;
}

static void risk_mask_to_label(uint8_t mask, char* out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if ((mask & RISK_MASK_ALL) == RISK_MASK_ALL) {
        snprintf(out, out_sz, "ALL");
        return;
    }

    const char* names[4] = { "CRITICAL", "HIGH", "MEDIUM", "LOW" };
    const uint8_t bits[4] = { RISK_MASK_CRITICAL, RISK_MASK_HIGH, RISK_MASK_MEDIUM, RISK_MASK_LOW };
    size_t used = 0;
    for (int i=0;i<4;i++) {
        if (!(mask & bits[i])) continue;
        const char* n = names[i];
        if (used && used+1 < out_sz) out[used++] = '+';
        snprintf(out + used, out_sz - used, "%s", n);
        used = strlen(out);
        if (used >= out_sz-1) break;
    }
    if (used == 0) snprintf(out, out_sz, "NONE");
}

static void event_type_mask_to_label(uint8_t mask, char* out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if ((mask & EVT_MASK_ALL) == EVT_MASK_ALL) {
        snprintf(out, out_sz, "ALL");
        return;
    }

    // If ONLY HTTP flood is selected, show the full label in Setup.
    if (mask == EVT_MASK_HTTP_FLOOD) {
        snprintf(out, out_sz, "HTTP Flood");
        return;
    }

    // Keep labels compact, but show "HTTP Flood" explicitly (requested).
    const char* names[7] = { "SCAN", "DDOS", "HTTP Flood", "SHELL", "WEB", "BRUTE", "SSH" };
    const uint8_t bits[7] = { EVT_MASK_SCAN, EVT_MASK_DDOS, EVT_MASK_HTTP_FLOOD, EVT_MASK_WEB_SHELL, EVT_MASK_WEB_ATTACK, EVT_MASK_BRUTE_WEB_LOGIN, EVT_MASK_SSH_BRUTEFORCE };
    size_t used = 0;
    for (int i = 0; i < 7; i++) {
        if (!(mask & bits[i])) continue;
        if (used && used + 1 < out_sz) out[used++] = '+';
        snprintf(out + used, out_sz - used, "%s", names[i]);
        used = strlen(out);
        if (used >= out_sz - 1) break;
    }
    if (used == 0) snprintf(out, out_sz, "NONE");
}

static void format_alert_summary(const char* event_line, char* out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if (!event_line) return;

    const char* p = strstr(event_line, "] ");
    const char* ip = p ? (p + 2) : event_line;
    while (*ip == ' ') ip++;

    char ipbuf[64] = {0};
    size_t i=0;
    while (ip[i] && ip[i] != ' ' && i < sizeof(ipbuf)-1) { ipbuf[i] = ip[i]; i++; }
    ipbuf[i] = '\0';

    char typebuf[64] = {0};
    const char* t = strstr(event_line, "TYPE:");
    if (t) {
        t += 5;
        while (*t == ' ') t++;
        size_t j=0;
        while (t[j] && t[j] != ' ' && t[j] != '\t' && j < sizeof(typebuf)-1) { typebuf[j] = t[j]; j++; }
        typebuf[j] = '\0';
    }

    char tsbuf[64] = {0};
    if (event_line[0] == '[') {
        const char* e = strchr(event_line, ']');
        if (e) {
            size_t n = (size_t)(e - event_line - 1);
            if (n >= sizeof(tsbuf)) n = sizeof(tsbuf)-1;
            memcpy(tsbuf, event_line + 1, n);
            tsbuf[n] = '\0';
        }
    }

    if (typebuf[0]) {
        snprintf(out, out_sz, "!!! ALERT CRITICAL: %s  TYPE:%s  [%s]", ipbuf[0]?ipbuf:"?", typebuf, tsbuf[0]?tsbuf:"");
    } else {
        snprintf(out, out_sz, "!!! ALERT CRITICAL: %s  [%s]", ipbuf[0]?ipbuf:"?", tsbuf[0]?tsbuf:"");
    }
}

static void draw_banner(struct ui* ui) {
    werase(ui->w_banner);
    panel_frame(ui->w_banner);

    char line1[256];
    snprintf(line1, sizeof(line1), " NetSkyMonitor v%s ", NSM_VERSION);
    int x = (ui->term_w - (int)strlen(line1)) / 2; if (x < 1) x = 1;
    if (x < 2) x = 2;
    int bw; int _bh; getmaxyx(ui->w_banner, _bh, bw); (void)_bh;
    wattron(ui->w_banner, A_BOLD);
    if (x >= 15) {
        int state = ui->opts->paused ? CP_RISK_MEDIUM : CP_STATUS_ON;
        if (has_colors()) wattron(ui->w_banner, COLOR_PAIR(state));
        mvwprintw(ui->w_banner, 0, 2, "%s", ui->opts->paused ? " [ PAUSA ] " : " [ LIVE ] ");
        if (has_colors()) wattroff(ui->w_banner, COLOR_PAIR(state));
    }
    mvwprintw_clip(ui->w_banner, 0, x, (bw-2-x), "%s", line1);    // Line 2 (interface + IPs, colored by NET TYPE selection)

    wattroff(ui->w_banner, A_BOLD);
    int xcur = 2;

    // IF
    mvwprintw_clip(ui->w_banner, 1, xcur, (bw-2-xcur), "IF: %.32s  ", ui->opts->ifname);
    xcur += (int)strlen("IF: " ) + (int)strlen(ui->opts->ifname) + 2;

    // IP (private / interface IP)
    mvwprintw_clip(ui->w_banner, 1, xcur, (bw-2-xcur), "IP: ");
    xcur += (int)strlen("IP: " );
    if (has_colors()) wattron(ui->w_banner, COLOR_PAIR(ui->opts->monitor_private ? CP_STATUS_ON : CP_STATUS_OFF));
    mvwprintw_clip(ui->w_banner, 1, xcur, (bw-2-xcur), "%.45s", ui->opts->if_ip);
    if (has_colors()) wattroff(ui->w_banner, COLOR_PAIR(ui->opts->monitor_private ? CP_STATUS_ON : CP_STATUS_OFF));
    xcur += (int)strlen(ui->opts->if_ip);
    mvwprintw_clip(ui->w_banner, 1, xcur, (bw-2-xcur), "  ");
    xcur += 2;

    // PUB (public IP)
    const char* pub = ui->opts->public_ip[0] ? ui->opts->public_ip : "?";
    mvwprintw_clip(ui->w_banner, 1, xcur, (bw-2-xcur), "PUB: ");
    xcur += (int)strlen("PUB: " );
    if (has_colors()) wattron(ui->w_banner, COLOR_PAIR(ui->opts->monitor_public ? CP_STATUS_ON : CP_STATUS_OFF));
    mvwprintw_clip(ui->w_banner, 1, xcur, (bw-2-xcur), "%.64s", pub);
    if (has_colors()) wattroff(ui->w_banner, COLOR_PAIR(ui->opts->monitor_public ? CP_STATUS_ON : CP_STATUS_OFF));
    xcur += (int)strlen(pub);
    mvwprintw_clip(ui->w_banner, 1, xcur, (bw-2-xcur), "  ");
    xcur += 2;

    // NOTE: GEO/LOG/PAUSE/SOUND/NET/RISK are now displayed in the dedicated "Setup" box.

    wrefresh(ui->w_banner);
}

static void draw_setup(struct ui* ui) {
    if (!ui || !ui->w_setup) return;
    werase(ui->w_setup);
    // Requested: keep the "Setup" label on the left side (not centered).
    draw_box_title_left(ui->w_setup, "Setup");

    int h, w;
    getmaxyx(ui->w_setup, h, w);
    (void)h;

    int xcur = 2;
    xcur = banner_print_onoff(ui->w_setup, 1, xcur, "GEO", ui->opts->geo_enabled);

    // LOG level
    const char* lv = (ui->opts->log_level == LOG_HIGH) ? "ALTO" : (ui->opts->log_level == LOG_MEDIUM) ? "MEDIO" : "BASSO";
    mvwprintw_clip(ui->w_setup, 1, xcur, (w-2-xcur), "LOG: %.16s  ", lv);
    xcur += (int)strlen("LOG: ") + (int)strlen(lv) + 2;

    xcur = banner_print_onoff(ui->w_setup, 1, xcur, "PAUSE", ui->opts->paused);
    xcur = banner_print_onoff(ui->w_setup, 1, xcur, "SOUND", ui->opts->sound);

    // NET TYPE summary
    mvwprintw_clip(ui->w_setup, 1, xcur, (w-2-xcur), "NET: ");
    xcur += (int)strlen("NET: ");
    if (has_colors()) wattron(ui->w_setup, COLOR_PAIR(ui->opts->monitor_private ? CP_STATUS_ON : CP_STATUS_OFF));
    mvwprintw_clip(ui->w_setup, 1, xcur, (w-2-xcur), "PRIV");
    if (has_colors()) wattroff(ui->w_setup, COLOR_PAIR(ui->opts->monitor_private ? CP_STATUS_ON : CP_STATUS_OFF));
    xcur += (int)strlen("PRIV");
    mvwprintw_clip(ui->w_setup, 1, xcur, (w-2-xcur), "/");
    xcur += 1;
    if (has_colors()) wattron(ui->w_setup, COLOR_PAIR(ui->opts->monitor_public ? CP_STATUS_ON : CP_STATUS_OFF));
    mvwprintw_clip(ui->w_setup, 1, xcur, (w-2-xcur), "PUB");
    if (has_colors()) wattroff(ui->w_setup, COLOR_PAIR(ui->opts->monitor_public ? CP_STATUS_ON : CP_STATUS_OFF));
    xcur += (int)strlen("PUB");
    mvwprintw_clip(ui->w_setup, 1, xcur, (w-2-xcur), "  ");
    xcur += 2;

    // RISK filter selection
    char rf[64];
    risk_mask_to_label(logger_get_risk_mask(ui->logger), rf, sizeof(rf));
    // Show the full selected combination (e.g. CRITICAL+HIGH+MEDIUM).
    // Previously we truncated to 8 chars which made the setup box look like it
    // was stuck on "CRITICAL".
    mvwprintw_clip(ui->w_setup, 1, xcur, (w-2-xcur), "RISK: %s  ", rf);
    xcur += (int)strlen("RISK: ") + (int)strlen(rf) + 2;

    // ATTACK TYPE (F5) selection
    char tf[64];
    event_type_mask_to_label(logger_get_type_mask(ui->logger), tf, sizeof(tf));
    // Keep the label aligned with other fields (avoid extra visual spacing).
    // NOTE: we keep the wording "ATTACK" in the setup row (shorter label) but
    // the meaning remains "ATTACK TYPE".
    mvwprintw_clip(ui->w_setup, 1, xcur, (w-2-xcur), "ATTACK: %.16s  ", tf);
    xcur += (int)strlen("ATTACK: ") + (int)strlen(tf) + 2;

    // If the terminal is tiny, ensure we don't overflow the box.
    if (xcur > w - 2) {
        // best-effort: ncurses will clip, but we avoid adding more content
    }

    wrefresh(ui->w_setup);
}

static void draw_left(struct ui* ui) {
    werase(ui->w_left);
    // Requested: align titles to the left (same style as Setup).
    draw_box_title_left(ui->w_left, "Ultimi IP");

    int h, w;
    getmaxyx(ui->w_left, h, w);

    size_t max_lines = (size_t)(h - 2);
    ensure_snap_buf(&ui->snap_left, &ui->snap_left_cap_lines, max_lines);
    char* buf = ui->snap_left;
    if (!buf) {
        wrefresh(ui->w_left);
        return;
    }

    // Default: show only the last 5 minutes of activity (windowed view) and
    // prioritize HIGH/CRITICAL to surface the most dangerous scans fast.
    size_t n = logger_recent_snapshot_window(ui->logger, buf, SNAP_LINE_LEN, max_lines, 300, true);
    // Used only for the scrollbar (lets the user see when the list is truncated).
    size_t total_recent = logger_recent_count_window(ui->logger, 300);

    // IMPORTANT:
    // "Ultimi IP" must respect the user-selected RISK TYPE (F4), so that
    // if the user selects e.g. CRITICAL+HIGH, LOW/MEDIUM activity is hidden.
    // This is a *display* filter; collection continues normally.
    const uint8_t mask = logger_get_risk_mask(ui->logger);
    // Print as produced by logger_recent_snapshot_window (already ordered to
    // prioritize HIGH/CRITICAL, then newest).
    int row = 1;

    // Optional REALTIME mode: prepend currently-active sessions ("Logging corrente")
    // so "Ultimi IP" updates immediately without waiting for session expiration.
    // Avoid duplicates by skipping entries whose IP was already printed.
    char printed_ips[128][64];
    size_t printed_n = 0;
    const uint8_t tmask = logger_get_type_mask(ui->logger);

    size_t live_total_filtered = 0;

    if (ui->opts && ui->opts->realtime_latest_ips) {
        scan_event_t act[MAX_ACTIVE_SHOW];
        size_t an = scanner_active_snapshot(ui->scanner, act, MAX_ACTIVE_SHOW);

        // Count how many live entries would be visible (for the scrollbar).
        for (size_t i = 0; i < an; i++) {
            const uint8_t ev_t = nsm_event_type_mask_from_scan_type(act[i].scan_type);
            const uint8_t ev_r = risk_level_to_mask(act[i].risk);
            if (tmask != EVT_MASK_ALL && (ev_t & tmask) == 0) continue;
            if (mask != RISK_MASK_ALL && (ev_r & mask) == 0) continue;
            live_total_filtered++;
        }

        // Sort like the right panel: highest risk first, then most recently active.
        if (an > 1) {
            for (size_t i = 0; i < an; i++) {
                for (size_t j = i + 1; j < an; j++) {
                    const int ri = risk_rank_active(act[i].risk);
                    const int rj = risk_rank_active(act[j].risk);
                    if (rj > ri || (rj == ri && act[j].end_ts > act[i].end_ts)) {
                        scan_event_t tmp = act[i];
                        act[i] = act[j];
                        act[j] = tmp;
                    }
                }
            }
        }

        char now_s[64];
        fmt_local_time(time(NULL), now_s, sizeof(now_s));

        for (size_t i = 0; i < an && row < h-1; i++) {
            // Apply view filters (type + risk) to live activity.
            const uint8_t ev_t = nsm_event_type_mask_from_scan_type(act[i].scan_type);
            const uint8_t ev_r = risk_level_to_mask(act[i].risk);
            if (tmask != EVT_MASK_ALL && (ev_t & tmask) == 0) continue;
            if (mask != RISK_MASK_ALL && (ev_r & mask) == 0) continue;

            // act[i].ip is a fixed-size array; cap how much we print/store.
            const char *ip_s = (act[i].ip[0]) ? act[i].ip : "-";
            if (ip_list_contains(printed_ips, printed_n, ip_s)) continue;

            char line[SNAP_LINE_LEN];
            snprintf(line, sizeof(line), "%s  %.63s  RISK:%s  LIVE", now_s, ip_s, risk_to_str(act[i].risk));
            mvwprintw_riskline(ui->w_left, row++, 1, w-2, line);
            if (printed_n < 128) {
                snprintf(printed_ips[printed_n], sizeof(printed_ips[printed_n]), "%.63s", ip_s);
                printed_n++;
            }
        }
    }

    // Single list view (last 5 minutes), already ordered by logger:
    // higher risk first, then newest. Apply the user-selected RISK TYPE (F4)
    // as a display filter. In REALTIME mode we also avoid duplicates.
    for (size_t i = 0; i < n && row < h-1; i++) {
        const char* line = buf + i*SNAP_LINE_LEN;
        if (mask && !riskline_matches_mask(line, mask)) continue;

        if (ui->opts && ui->opts->realtime_latest_ips) {
            char ip[64];
            recentline_extract_ip(line, ip, sizeof(ip));
            if (ip_list_contains(printed_ips, printed_n, ip)) continue;
            if (printed_n < 128 && ip[0]) {
                snprintf(printed_ips[printed_n], sizeof(printed_ips[printed_n]), "%s", ip);
                printed_n++;
            }
        }

        mvwprintw_riskline(ui->w_left, row++, 1, w-2, line);
    }

    // Scrollbar for "Ultimi IP" when the result set is larger than the visible area.
    // In REALTIME mode we approximate the total as (recent window + live active).
    {
        size_t total_display = total_recent;
        if (ui->opts && ui->opts->realtime_latest_ips) total_display += live_total_filtered;
        int content_h = h - 2;
        if (content_h > 0 && w > 3) {
            draw_scrollbar(ui->w_left, 1, content_h, total_display, 0, (size_t)content_h, w-2);
        }
    }
    wrefresh(ui->w_left);
}

static void draw_right(struct ui* ui) {
    werase(ui->w_right);
    // Requested: align titles to the left (same style as Setup).
    draw_box_title_left(ui->w_right, "Logging corrente");

    int h, w;
    getmaxyx(ui->w_right, h, w);
    // Inner width usable for text (keep 1-char padding + borders).
    const int inner_w = (w > 2) ? (w - 2) : 0;

    scan_event_t act[MAX_ACTIVE_SHOW];
    size_t n = scanner_active_snapshot(ui->scanner, act, MAX_ACTIVE_SHOW);

    // Sort so the panel "Logging corrente" always focuses first on the
    // most dangerous scan (CRITICAL → HIGH → MEDIUM → LOW) and, within the
    // same risk, the most recently active.
    //
    // Why: the right panel is the "who is attacking right now" view.
    // We want the user to instantly see the riskiest IPs first, and among
    // them the one with the freshest activity.
    if (n > 1) {
        for (size_t i = 0; i < n; i++) {
            for (size_t j = i + 1; j < n; j++) {
                const int ri = risk_rank_active(act[i].risk);
                const int rj = risk_rank_active(act[j].risk);
                if (rj > ri ||
                    (rj == ri && act[j].end_ts > act[i].end_ts) ||
                    (rj == ri && act[j].end_ts == act[i].end_ts &&
                     strcmp(act[j].ip, act[i].ip) < 0)) {
                    scan_event_t tmp = act[i];
                    act[i] = act[j];
                    act[j] = tmp;
                }
            }
        }
    }

    if (n == 0) {
        if (h > 2 && inner_w > 0) {
            const char* msg = "Nessuna attivita'...";
            mvwprintw(ui->w_right, 1, 1, "%.*s", inner_w, msg);
        }
    } else {
        // Pick first element as "current" (already sorted by risk/recency).
        scan_event_t* cur = &act[0];
        if (inner_w > 0) {
            char line[256];
            if (h > 2) {
                snprintf(line, sizeof(line), "IP: %s", cur->ip);
                mvwprintw(ui->w_right, 1, 1, "%.*s", inner_w, line);
            }
            if (h > 3) {
                // Keep terminology consistent with dashboard/Setup.
                const char* lbl = "ATTACK TYPE: ";
                mvwprintw(ui->w_right, 2, 1, "%.*s", inner_w, lbl);
                int x = 1 + (int)strlen(lbl);
                int cp_t = type_color_pair_from_scan_type(cur->scan_type);
                if (cp_t != 0 && has_colors()) wattron(ui->w_right, COLOR_PAIR(cp_t));
                mvwprintw(ui->w_right, 2, x, "%.*s", (inner_w - (int)strlen(lbl) > 0 ? inner_w - (int)strlen(lbl) : 0), cur->scan_type);
                if (cp_t != 0 && has_colors()) wattroff(ui->w_right, COLOR_PAIR(cp_t));
            }
        }
        {
            int cp = risk_color_pair(cur->risk);
            if (cp != 0 && has_colors()) wattron(ui->w_right, COLOR_PAIR(cp));
            if (h > 4 && inner_w > 0) {
                char line[128];
                snprintf(line, sizeof(line), "Rischio: %s", risk_to_str(cur->risk));
                mvwprintw(ui->w_right, 3, 1, "%.*s", inner_w, line);
            }
            if (cp != 0 && has_colors()) wattroff(ui->w_right, COLOR_PAIR(cp));
        }

        char ts[64];
        fmt_local_time(cur->end_ts, ts, sizeof(ts));
        if (h > 5 && inner_w > 0) {
            char line[128];
            snprintf(line, sizeof(line), "Ultimo pkt: %s", ts);
            mvwprintw(ui->w_right, 4, 1, "%.*s", inner_w, line);
        }

        // Also list a few more active scanners
        int row = 6;
        if (h > 6 && inner_w > 0) {
            char line[128];
            snprintf(line, sizeof(line), "Attivi: %zu", n);
            mvwprintw(ui->w_right, 5, 1, "%.*s", inner_w, line);
        }
        for (size_t i=0;i<n && row < h-1;i++) {
            char tss[32];
            fmt_local_time(act[i].end_ts, tss, sizeof(tss));
            // Compact list line: IP + RISK + last activity timestamp.
            // Keep it stable on resize by clipping to panel width.
            char line[256];
            // Use precision limits to avoid -Wformat-truncation warnings and
            // to keep the layout stable even if strings are unexpectedly long.
            const char *ip_s = (act[i].ip[0]) ? act[i].ip : "-";
            snprintf(line, sizeof(line), "%-15.15s %-8.8s %.31s",
                     ip_s, risk_to_str(act[i].risk), tss);

            int cp = risk_color_pair(act[i].risk);
            if (cp != 0 && has_colors()) wattron(ui->w_right, COLOR_PAIR(cp));
            if (inner_w > 0)
                mvwprintw(ui->w_right, row++, 1, "%.*s", inner_w, line);
            else
                row++;
            if (cp != 0 && has_colors()) wattroff(ui->w_right, COLOR_PAIR(cp));
        }
    }

    wrefresh(ui->w_right);
}

static void draw_bottom(struct ui* ui) {
    werase(ui->w_bottom);
    // Requested: align titles to the left (same style as Setup).
    draw_box_title_left(ui->w_bottom, "Log eventi (UP/DOWN PgUp PgDn per scroll)");

    int h, w;
    getmaxyx(ui->w_bottom, h, w);

    // Optional synthetic alert line pinned at the top (very visible).
    bool show_alert = false;
    char alert_ev[SNAP_LINE_LEN];
    risk_level_t alert_risk = RISK_LOW;
    time_t alert_ts = 0;
    if (logger_get_recent_alert(ui->logger, RISK_CRITICAL, 30, alert_ev, sizeof(alert_ev), &alert_risk, &alert_ts)) {
        (void)alert_risk;
        show_alert = true;
    }

    size_t max_lines = (size_t)(h - 3);
    if (show_alert && max_lines > 1) max_lines -= 1; // reserve 1 row for synthetic alert
    ensure_snap_buf(&ui->snap_bottom, &ui->snap_bottom_cap_lines, max_lines);
    char* buf = ui->snap_bottom;
    if (!buf) {
        wrefresh(ui->w_bottom);
        return;
    }

    size_t total = 0;
        size_t n = logger_events_snapshot(ui->logger, buf, SNAP_LINE_LEN, max_lines, ui->scroll, &total);

        int start_row = 1;
        if (show_alert) {
            char summary[SNAP_LINE_LEN];
            format_alert_summary(alert_ev, summary, sizeof(summary));
            int cp = risk_color_pair(RISK_CRITICAL);
            if (cp != 0 && has_colors()) wattron(ui->w_bottom, COLOR_PAIR(cp));
            mvwprintw(ui->w_bottom, start_row++, 1, "%.*s", w-2, summary);
            if (cp != 0 && has_colors()) wattroff(ui->w_bottom, COLOR_PAIR(cp));
        }

        for (size_t i=0;i<n;i++) {
            mvwprintw_riskline(ui->w_bottom, start_row + (int)i, 1, w-2, buf + i*SNAP_LINE_LEN);
        }

        // Visible scrollbar when the events list is longer than the viewport.
        // Reserve the last inner row (h-2) for the footer buttons.
        int content_h = (h - 2) - start_row;
        if (content_h > 0 && w > 3) {
            draw_scrollbar(ui->w_bottom, start_row, content_h, total, ui->scroll, (size_t)content_h, w-2);
        }

    // footer keys: clickable "buttons" (mouse) + function keys.
    struct {
        const char* label;
        int key;
    } btns_left[] = {
        {"F1 README",     KEY_F(1)},
        {"F2 UTILS",      KEY_F(2)},
        {"F3 LOG LVL",    KEY_F(3)},
        {"F4 RISK TYPE",  KEY_F(4)},
        {"F5 ATTACK TYPE",KEY_F(5)},
        {"F6 DDOS LOG",   KEY_F(6)},
        {"F7 NET TYPE",   KEY_F(7)},
        {"F8 WEB",        KEY_F(8)},
    };
    const size_t btns_left_n = sizeof(btns_left)/sizeof(btns_left[0]);

    const char* key_f8 = "F9 ESCI";

    // scrollbar info (placed to the right, but left of F8 if needed)
    char info[128];
    snprintf(info, sizeof(info), "%zu/%zu", (ui->scroll + n), total);

    // compute right-anchored positions
    int x_f8   = w - (int)strlen(key_f8) - 2;
    if (x_f8 < 2) x_f8 = 2;

    int x_info = x_f8 - (int)strlen(info) - 2;
    if (x_info < 2) x_info = 2;

    // reset footer click areas
    ui->footer_btn_n = 0;
    int begy, begx;
    getbegyx(ui->w_bottom, begy, begx);
    int footer_y_screen = begy + (h - 2);

    // draw left "buttons" with per-button hitboxes
    int x = 1;
    int avail_left = x_info - 2; // space from col=1..x_info-1 (inside border)
    for (size_t i=0;i<btns_left_n;i++) {
        const char* lab = btns_left[i].label;
        int len = (int)strlen(lab);
        if (avail_left <= 0) break;
        if (x + len > avail_left) break;
        mvwprintw(ui->w_bottom, h-2, x, "%s", lab);

        if (ui->footer_btn_n < (int)(sizeof(ui->footer_btn)/sizeof(ui->footer_btn[0]))) {
            ui->footer_btn[ui->footer_btn_n].key = btns_left[i].key;
            ui->footer_btn[ui->footer_btn_n].x1  = begx + x;
            ui->footer_btn[ui->footer_btn_n].x2  = begx + x + len - 1;
            ui->footer_btn[ui->footer_btn_n].y   = footer_y_screen;
            ui->footer_btn_n++;
        }

        x += len;
        if (x + 2 < avail_left) {
            mvwprintw(ui->w_bottom, h-2, x, "  ");
            x += 2;
        } else {
            break;
        }
    }

    // draw right-side info and F8
    mvwprintw(ui->w_bottom, h-2, x_info, "%s", info);
    mvwprintw(ui->w_bottom, h-2, x_f8, "%s", key_f8);

    // right "button" (F8)
    {
        int len = (int)strlen(key_f8);
        if (ui->footer_btn_n < (int)(sizeof(ui->footer_btn)/sizeof(ui->footer_btn[0]))) {
            ui->footer_btn[ui->footer_btn_n].key = KEY_F(9);
            ui->footer_btn[ui->footer_btn_n].x1  = begx + x_f8;
            ui->footer_btn[ui->footer_btn_n].x2  = begx + x_f8 + len - 1;
            ui->footer_btn[ui->footer_btn_n].y   = footer_y_screen;
            ui->footer_btn_n++;
        }
    }

    wrefresh(ui->w_bottom);
}

static int popup_utils_menu(bool sound_on, bool paused, bool realtime_latest_ips, bool apache_http_flood) {
    int th, tw;
    getmaxyx(stdscr, th, tw);

    const int n = 5;
    const char* labels[5] = {
        "Beep",
        "Pulisci log",
        "Pausa",
        "Ultimi IP live",
        "Apache HTTP Flood"
    };
    // Mark toggles as active for color only (action 2 is not a toggle).
    bool active[5] = { sound_on, false, paused, realtime_latest_ips, apache_http_flood };

    int w = 36;
    int h = n + 8;
    if (w > tw - 4) w = tw - 4;
    if (h > th - 4) h = th - 4;
    int y = (th - h) / 2;
    int x = (tw - w) / 2;

    WINDOW* win = newwin(h, w, y, x);
    keypad(win, TRUE);
    nodelay(win, FALSE);
    wtimeout(win, -1);

    int cur = 0;
    while (1) {
        werase(win);
        panel_frame(win);
        mvwprintw(win, 0, 2, " UTILS ");

        int start_y = 2;
        for (int i = 0; i < n; i++) {
            int ry = start_y + i;

            if (has_colors() && active[i]) wattron(win, COLOR_PAIR(CP_STATUS_ON) | A_BOLD);
            if (i == cur) wattron(win, A_REVERSE);

            // show ON/OFF for toggles (except clear)
            if (i == 1) {
                mvwprintw(win, ry, 2, " %d) %-22s", i + 1, labels[i]);
            } else {
                mvwprintw(win, ry, 2, " %d) %-18s [%s]", i + 1, labels[i], active[i] ? "ON" : "OFF");
            }

            if (i == cur) wattroff(win, A_REVERSE);
            if (has_colors() && active[i]) wattroff(win, COLOR_PAIR(CP_STATUS_ON) | A_BOLD);
        }

        int fy = h - 3;
        mvwprintw(win, fy,     2, "UP/DN Move   1-5 Select");
        mvwprintw(win, fy + 1, 2, "ENTER OK     ESC Cancel");
        wrefresh(win);

        int ch = popup_getch(win);
        if (ch == KEY_UP) cur = (cur + n - 1) % n;
        else if (ch == KEY_DOWN) cur = (cur + 1) % n;
        else if (ch >= '1' && ch <= '5') { cur = ch - '1'; }
        else if (ch == 10 || ch == KEY_ENTER) { delwin(win); return cur + 1; }
        else if (ch == 27) { delwin(win); return 0; }
        else if (ch == KEY_MOUSE) {
            MEVENT ev;
            if (getmouse(&ev) == OK) {
                int wy = ev.y - y;
                int wx = ev.x - x;
                (void)wx;
                if (wy >= start_y && wy < start_y + n) {
                    int idx = wy - start_y;
                    if (idx >= 0 && idx < n) { cur = idx; delwin(win); return cur + 1; }
                }
            }
        }
    }
}

static void popup_center(const char* title, const char** lines, size_t nlines) {
    int th, tw;
    getmaxyx(stdscr, th, tw);
    int w = tw < 80 ? tw - 4 : 80;
    int h = (int)nlines + 4;
    if (h > th-2) h = th-2;
    int y = (th - h)/2;
    int x = (tw - w)/2;
    WINDOW* win = newwin(h, w, y, x);
    keypad(win, TRUE);
    nodelay(win, FALSE);
    wtimeout(win, -1);
    panel_frame(win);
    mvwprintw(win, 0, 2, " %s ", title);
    for (int i=0;i<(int)nlines && i<h-3;i++) {
        mvwprintw(win, 2+i, 2, "%.*s", w-4, lines[i]);
    }
    mvwprintw(win, h-2, 2, "Premi un tasto per chiudere...");
    wrefresh(win);
    (void)popup_getch(win);
    // Fully erase the popup and refresh the underlying screen to avoid
    // "ghost" remnants on some terminals.
    werase(win);
    wrefresh(win);
    delwin(win);
    touchwin(stdscr);
    wrefresh(stdscr);
}

static void popup_scroll(const char* title, char** lines, size_t nlines) {
    int th, tw;
    getmaxyx(stdscr, th, tw);
    int w = (tw < 140) ? (tw - 4) : 140;
    if (w < 40) w = tw - 2;
    int h = (th < 30) ? (th - 4) : 30;
    if (h < 10) h = th - 2;
    int y = (th - h)/2;
    int x = (tw - w)/2;
    WINDOW* win = newwin(h, w, y, x);
    keypad(win, TRUE);
    nodelay(win, FALSE);
    wtimeout(win, -1);
    panel_frame(win);
    mvwprintw(win, 0, 2, " %s ", title);

    size_t scroll = 0;
    while (1) {
        // Clear ONLY the interior area. Using wclrtoeol() here would also erase
        // the right border (column w-1), causing the "missing contour" bug.
        for (int row = 0; row < h - 3; row++) {
            int idx = (int)scroll + row;
            // Clear the inner line (columns 1..w-2). Borders are at 0 and w-1.
            mvwhline(win, 1 + row, 1, ' ', w - 2);
            if (idx >= 0 && (size_t)idx < nlines) {
                mvwprintw(win, 1 + row, 2, "%.*s", w - 4, lines[idx] ? lines[idx] : "");
            }
        }
        char footer[128];
        snprintf(footer, sizeof(footer), "UP/DOWN PgUp/PgDn  ESC per chiudere   %zu/%zu", (scroll < nlines ? scroll+1 : nlines), nlines);
        mvwhline(win, h - 2, 1, ' ', w - 2);
        mvwprintw(win, h-2, 2, "%.*s", w-4, footer);

        // Optional scrollbar (inside the right border) to make it clear the popup is scrollable.
        if (nlines > (size_t)(h - 3)) {
            int track_x = w - 2;
            int track_h = h - 3;
            for (int ry = 0; ry < track_h; ry++) {
                mvwaddch(win, 1 + ry, track_x, ACS_VLINE);
            }
            // Thumb position proportional to scroll.
            size_t max_scroll = nlines - (size_t)(h - 3);
            int thumb_y = 0;
            if (max_scroll > 0) {
                thumb_y = (int)((scroll * (size_t)(track_h - 1)) / max_scroll);
            }
            mvwaddch(win, 1 + thumb_y, track_x, ACS_CKBOARD);
        }

        // Re-draw border and title every frame (safe + prevents visual artifacts on some terminals).
        panel_frame(win);
        mvwprintw(win, 0, 2, " %s ", title);
        wrefresh(win);

        int ch = popup_getch(win);
        if (ch == 27 || ch == 'q' || ch == 'Q') break;

        if (ch == KEY_MOUSE) {
            MEVENT ev;
            if (getmouse(&ev) == OK) {
                // Mouse wheel: scroll inside popup.
                if (ev.bstate & BUTTON4_PRESSED) {
                    if (scroll > 0) scroll--;
                    continue;
                }
                if (ev.bstate & BUTTON5_PRESSED) {
                    if (scroll + (size_t)(h-3) < nlines) scroll++;
                    continue;
                }

                // Click on the scrollbar track to jump.
                if (nlines > (size_t)(h - 3) && (ev.bstate & (BUTTON1_CLICKED | BUTTON1_PRESSED | BUTTON1_RELEASED))) {
                    int wy = ev.y - y;
                    int wx = ev.x - x;
                    int track_x = w - 2;
                    int track_top = 1;
                    int track_h = h - 3;
                    if (wx == track_x && wy >= track_top && wy < track_top + track_h) {
                        size_t shown = (size_t)(h - 3);
                        size_t max_scroll = nlines - shown;
                        int rel = wy - track_top;
                        size_t ns = (track_h > 1) ? (size_t)((rel * (int)max_scroll) / (track_h - 1)) : 0;
                        if (ns > max_scroll) ns = max_scroll;
                        scroll = ns;
                        continue;
                    }
                }
            }
        }

        if (ch == KEY_UP) {
            if (scroll > 0) scroll--;
        } else if (ch == KEY_DOWN) {
            if (scroll + (size_t)(h-3) < nlines) scroll++;
        } else if (ch == KEY_PPAGE) {
            size_t step = (size_t)(h-3);
            scroll = (scroll > step) ? (scroll - step) : 0;
        } else if (ch == KEY_NPAGE) {
            size_t step = (size_t)(h-3);
            if (scroll + step < nlines) scroll += step;
        }
    }
    // Same "ghost" fix as popup_center.
    werase(win);
    wrefresh(win);
    delwin(win);
    touchwin(stdscr);
    wrefresh(stdscr);
}

static char** read_text_file_lines(const char* path, size_t* out_n) {
    if (out_n) *out_n = 0;
    FILE* fp = fopen(path, "r");
    if (!fp) return NULL;
    size_t cap = 256;
    size_t n = 0;
    char** lines = (char**)calloc(cap, sizeof(char*));
    if (!lines) { fclose(fp); return NULL; }

    char buf[1024];
    while (fgets(buf, sizeof(buf), fp)) {
        size_t len = strlen(buf);
        while (len && (buf[len-1] == '\n' || buf[len-1] == '\r')) buf[--len] = '\0';
        if (n == cap) {
            cap *= 2;
            char** tmp = (char**)realloc(lines, cap * sizeof(char*));
            if (!tmp) break;
            lines = tmp;
        }
        lines[n] = strdup(buf);
        if (!lines[n]) break;
        n++;
    }
    fclose(fp);
    if (out_n) *out_n = n;
    return lines;
}

static void free_lines(char** lines, size_t n) {
    if (!lines) return;
    for (size_t i=0;i<n;i++) free(lines[i]);
    free(lines);
}

static log_level_t popup_log_level(log_level_t current) {
    int th, tw;
    getmaxyx(stdscr, th, tw);

    const int n = 3;
    const log_level_t vals[3] = { LOG_HIGH, LOG_MEDIUM, LOG_LOW };
    const char* labels[3] = { "ALTO (conservativo)", "MEDIO (bilanciato)", "BASSO (sensibile)" };

    int w = 40;
    int h = n + 8;
    if (w > tw - 4) w = tw - 4;
    if (h > th - 4) h = th - 4;
    int y = (th - h) / 2;
    int x = (tw - w) / 2;

    WINDOW* win = newwin(h, w, y, x);
    keypad(win, TRUE);
    nodelay(win, FALSE);
    wtimeout(win, -1);

    int cur = 0;
    for (int i = 0; i < n; i++) if (vals[i] == current) cur = i;

    while (1) {
        werase(win);
        panel_frame(win);
        mvwprintw(win, 0, 2, " LOG LEVEL ");

        int start_y = 2;
        for (int i = 0; i < n; i++) {
            int ry = start_y + i;
            if (ry >= h - 4) break;

            bool active = (vals[i] == current);
            if (has_colors() && active) wattron(win, COLOR_PAIR(CP_STATUS_ON) | A_BOLD);
            if (i == cur) wattron(win, A_REVERSE);

            mvwprintw(win, ry, 2, " %d) %-26s", i + 1, labels[i]);

            if (i == cur) wattroff(win, A_REVERSE);
            if (has_colors() && active) wattroff(win, COLOR_PAIR(CP_STATUS_ON) | A_BOLD);
        }

        int fy = h - 3;
        mvwprintw(win, fy,     2, "UP/DN Move   1-3 Select");
        mvwprintw(win, fy + 1, 2, "ENTER OK     ESC Cancel");
        wrefresh(win);

        int ch = popup_getch(win);
        if (ch == KEY_UP) cur = (cur + n - 1) % n;
        else if (ch == KEY_DOWN) cur = (cur + 1) % n;
        else if (ch >= '1' && ch <= '3') { cur = ch - '1'; current = vals[cur]; }
        else if (ch == 10 || ch == KEY_ENTER) break;
        else if (ch == 27) { delwin(win); return current; }
        else if (ch == KEY_MOUSE) {
            MEVENT ev;
            if (getmouse(&ev) == OK) {
                int wy = ev.y - y;
                int wx = ev.x - x;
                (void)wx;
                if (wy >= start_y && wy < start_y + n) {
                    int idx = wy - start_y;
                    if (idx >= 0 && idx < n) { cur = idx; current = vals[cur]; }
                }
            }
        }
    }

    delwin(win);
    return current;
}

static uint8_t popup_risk_selector(uint8_t current) {
    int th, tw;
    getmaxyx(stdscr, th, tw);

    const int n = 5;
    const char* labels[5] = { "CRITICAL", "HIGH", "MEDIUM", "LOW", "ALL" };

    bool sel[5] = {0};
    sel[0] = (current & RISK_MASK_CRITICAL) != 0;
    sel[1] = (current & RISK_MASK_HIGH) != 0;
    sel[2] = (current & RISK_MASK_MEDIUM) != 0;
    sel[3] = (current & RISK_MASK_LOW) != 0;
    sel[4] = ((current & RISK_MASK_ALL) == RISK_MASK_ALL);
    if (sel[4]) { sel[0]=sel[1]=sel[2]=sel[3]=true; }

    int w = 30;
    int h = n + 8;
    if (w > tw - 4) w = tw - 4;
    if (h > th - 4) h = th - 4;
    int y = (th - h) / 2;
    int x = (tw - w) / 2;

    WINDOW* win = newwin(h, w, y, x);
    keypad(win, TRUE);
    nodelay(win, FALSE);
    wtimeout(win, -1);

    int cur = 0;
    while (1) {
        werase(win);
        panel_frame(win);
        mvwprintw(win, 0, 2, " RISK FILTER ");

        int start_y = 2;
        for (int i = 0; i < n; i++) {
            int ry = start_y + i;

            if (has_colors() && sel[i]) wattron(win, COLOR_PAIR(CP_STATUS_ON) | A_BOLD);
            if (i == cur) wattron(win, A_REVERSE);

            mvwprintw(win, ry, 2, " %d) [%c] %-10s", i + 1, sel[i] ? 'X' : ' ', labels[i]);

            if (i == cur) wattroff(win, A_REVERSE);
            if (has_colors() && sel[i]) wattroff(win, COLOR_PAIR(CP_STATUS_ON) | A_BOLD);
        }

        int fy = h - 3;
        mvwprintw(win, fy,     2, "UP/DN Move   1-5 Toggle");
        mvwprintw(win, fy + 1, 2, "ENTER OK     ESC Cancel");
        wrefresh(win);

        int ch = popup_getch(win);
        if (ch == KEY_UP) cur = (cur + n - 1) % n;
        else if (ch == KEY_DOWN) cur = (cur + 1) % n;
        else if (ch == ' ' || (ch >= '1' && ch <= '5')) {
            int idx = (ch == ' ') ? cur : (ch - '1');
            if (idx >= 0 && idx < n) {
                sel[idx] = !sel[idx];
                if (idx == 4) {
                    if (sel[4]) { sel[0]=sel[1]=sel[2]=sel[3]=true; }
                } else {
                    bool all4 = sel[0] && sel[1] && sel[2] && sel[3];
                    sel[4] = all4;
                }
            }
        } else if (ch == 10 || ch == KEY_ENTER) break;
        else if (ch == 27) { delwin(win); return current; }
        else if (ch == KEY_MOUSE) {
            MEVENT ev;
            if (getmouse(&ev) == OK) {
                int wy = ev.y - y;
                int wx = ev.x - x;
                (void)wx;
                if (wy >= start_y && wy < start_y + n) {
                    int idx = wy - start_y;
                    if (idx >= 0 && idx < n) {
                        cur = idx;
                        sel[cur] = !sel[cur];
                        if (cur == 4) {
                            if (sel[4]) { sel[0]=sel[1]=sel[2]=sel[3]=true; }
                        } else {
                            bool all4 = sel[0] && sel[1] && sel[2] && sel[3];
                            sel[4] = all4;
                        }
                    }
                }
            }
        }
    }

    delwin(win);

    uint8_t mask = 0;
    if (sel[0]) mask |= RISK_MASK_CRITICAL;
    if (sel[1]) mask |= RISK_MASK_HIGH;
    if (sel[2]) mask |= RISK_MASK_MEDIUM;
    if (sel[3]) mask |= RISK_MASK_LOW;
    if ((mask & RISK_MASK_ALL) == RISK_MASK_ALL) return RISK_MASK_ALL;
    return mask ? mask : current;
}

// ATTACK TYPE selector (F5) - professional popup (compact, aligned, no wrapping).
static uint8_t popup_attack_type(logger_t* lg, uint8_t current) {
    // lg is currently not needed in the simplified F5 popup (kept for API compatibility).
    (void)lg;
    int th, tw;
    getmaxyx(stdscr, th, tw);

    // Default: ALL if nothing is set.
    if ((current & EVT_MASK_ALL) == 0) current = EVT_MASK_ALL;

    const int n = 7;
    const uint8_t bits[7] = {
        EVT_MASK_SCAN,
        EVT_MASK_DDOS,
        EVT_MASK_HTTP_FLOOD,
        EVT_MASK_WEB_SHELL,
        EVT_MASK_WEB_ATTACK,
        EVT_MASK_BRUTE_WEB_LOGIN,
        EVT_MASK_SSH_BRUTEFORCE
    };
    const char* labels[7] = {
        "Scan / Recon",
        "DDoS / L4",
        "HTTP Flood / L7",
        "Web Shell",
        "Web Attacks",
        "Web Login Brute",
        "SSH Brute / Spray"
    };

    bool sel[7] = {0};
    for (int i = 0; i < n; i++) sel[i] = (current & bits[i]) != 0;

    // Popup sizing (compact + centered)
    int w = 36;
    int h = n + 8;
    if (w > tw - 4) w = tw - 4;
    if (h > th - 4) h = th - 4;
    int y = (th - h) / 2;
    int x = (tw - w) / 2;

    WINDOW* win = newwin(h, w, y, x);
    keypad(win, TRUE);
    nodelay(win, FALSE);
    wtimeout(win, -1);
    panel_frame(win);
    mvwprintw(win, 0, 2, " ATTACK FILTER ");

    int cur = 0;

    while (1) {
        // Clear content area
        for (int r = 1; r < h-1; r++) {
            mvwhline(win, r, 1, ' ', w-2);
        }

        // Render list
        int start_y = 2;
        for (int i = 0; i < n; i++) {
            int ry = start_y + i;
            if (ry >= h-3) break;

            // Active categories in a different color
            if (has_colors() && sel[i]) wattron(win, COLOR_PAIR(CP_STATUS_ON) | A_BOLD);

            if (i == cur) wattron(win, A_REVERSE);

            mvwprintw(win, ry, 2, "[%c] %-22s", sel[i] ? 'X' : ' ', labels[i]);

            if (i == cur) wattroff(win, A_REVERSE);

            if (has_colors() && sel[i]) wattroff(win, COLOR_PAIR(CP_STATUS_ON) | A_BOLD);
        }

        // Footer
        int fy = h-3;
        if (fy > 1) {
            mvwprintw(win, fy,     2, "UP/DN Move   1-7 Toggle");
            mvwprintw(win, fy + 1, 2, "A All  N None  ENTER OK");
            mvwprintw(win, fy + 2, 2, "ESC Cancel");
        }

        wrefresh(win);

        int ch = wgetch(win);

        if (ch == KEY_UP) {
            cur = (cur + n - 1) % n;
        } else if (ch == KEY_DOWN) {
            cur = (cur + 1) % n;
        } else if (ch >= '1' && ch <= '7') {
            int idx = ch - '1';
            if (idx >= 0 && idx < n) sel[idx] = !sel[idx];
        } else if (ch == 'a' || ch == 'A') {
            for (int i = 0; i < n; i++) sel[i] = true;
        } else if (ch == 'n' || ch == 'N') {
            for (int i = 0; i < n; i++) sel[i] = false;
        } else if (ch == 10 || ch == KEY_ENTER) {
            break;
        } else if (ch == 27) {
            delwin(win);
            return current;
        }
    }

    delwin(win);

    uint8_t mask = 0;
    for (int i = 0; i < n; i++) if (sel[i]) mask |= bits[i];

    // If user deselects everything, keep previous setting to avoid "show nothing" surprises.
    return (mask & EVT_MASK_ALL) ? mask : current;
}

// NET TYPE selector (F7)
#define NET_MASK_PRIVATE 0x01
#define NET_MASK_PUBLIC  0x02

static uint8_t popup_net_type(uint8_t current) {
    int th, tw;
    getmaxyx(stdscr, th, tw);

    const int n = 2;
    const uint8_t bits[2] = { NET_MASK_PRIVATE, NET_MASK_PUBLIC };
    const char* labels[2] = { "Rete privata", "Rete pubblica" };

    bool sel[2] = {0};
    sel[0] = (current & NET_MASK_PRIVATE) != 0;
    sel[1] = (current & NET_MASK_PUBLIC) != 0;

    int w = 34;
    int h = n + 8;
    if (w > tw - 4) w = tw - 4;
    if (h > th - 4) h = th - 4;
    int y = (th - h) / 2;
    int x = (tw - w) / 2;

    WINDOW* win = newwin(h, w, y, x);
    keypad(win, TRUE);
    nodelay(win, FALSE);
    wtimeout(win, -1);

    int cur = 0;
    while (1) {
        werase(win);
        panel_frame(win);
        mvwprintw(win, 0, 2, " NET TYPE ");

        int start_y = 2;
        for (int i = 0; i < n; i++) {
            int ry = start_y + i;

            if (has_colors() && sel[i]) wattron(win, COLOR_PAIR(CP_STATUS_ON) | A_BOLD);
            if (i == cur) wattron(win, A_REVERSE);

            mvwprintw(win, ry, 2, " %d) [%c] %-18s", i + 1, sel[i] ? 'X' : ' ', labels[i]);

            if (i == cur) wattroff(win, A_REVERSE);
            if (has_colors() && sel[i]) wattroff(win, COLOR_PAIR(CP_STATUS_ON) | A_BOLD);
        }

        int fy = h - 3;
        mvwprintw(win, fy,     2, "UP/DN Move   1-2 Toggle");
        mvwprintw(win, fy + 1, 2, "ENTER OK     ESC Cancel");
        wrefresh(win);

        int ch = popup_getch(win);
        if (ch == KEY_UP) cur = (cur + n - 1) % n;
        else if (ch == KEY_DOWN) cur = (cur + 1) % n;
        else if (ch == ' ' || (ch >= '1' && ch <= '2')) {
            int idx = (ch == ' ') ? cur : (ch - '1');
            if (idx >= 0 && idx < n) sel[idx] = !sel[idx];
        } else if (ch == 10 || ch == KEY_ENTER) break;
        else if (ch == 27) { delwin(win); return current; }
        else if (ch == KEY_MOUSE) {
            MEVENT ev;
            if (getmouse(&ev) == OK) {
                int wy = ev.y - y;
                int wx = ev.x - x;
                (void)wx;
                if (wy >= start_y && wy < start_y + n) {
                    int idx = wy - start_y;
                    if (idx >= 0 && idx < n) { cur = idx; sel[cur] = !sel[cur]; }
                }
            }
        }
    }

    delwin(win);

    uint8_t mask = 0;
    for (int i = 0; i < n; i++) if (sel[i]) mask |= bits[i];
    return mask ? mask : current;
}


static void relayout(struct ui* ui) {
    // Hard guard: trust the *real* terminal size from ioctl.
    // During minimize/rapid resize, ncurses can temporarily keep stale LINES/COLS.
    // Entering resizeterm()/delwin()/newwin() while the real size is tiny can
    // corrupt ncurses internals and crash with free(): invalid pointer.
    {
        struct winsize ws;
        if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
            ui->term_h = (int)ws.ws_row;
            ui->term_w = (int)ws.ws_col;
            if (ui->term_h < 5 || ui->term_w < 20) {
                ui->force_redraw = true;
                return;
            }
        } else {
            // If ioctl fails, fall back to ncurses (best effort).
            getmaxyx(stdscr, ui->term_h, ui->term_w);
            if (ui->term_h < 5 || ui->term_w < 20) {
                ui->force_redraw = true;
                return;
            }
        }
    }
    // Ensure ncurses internal structures match the real terminal size.
    // Some terminals (especially tmux/SSH) can deliver a resize *right after*
    // program start; without resizeterm()/clearok() you may see truncated boxes
    // or partially drawn widgets until the next full repaint.
    if (is_term_resized(ui->term_h, ui->term_w)) {
        resizeterm(ui->term_h, ui->term_w);
        getmaxyx(stdscr, ui->term_h, ui->term_w);
    }

    int banner_h = 3;
    int setup_h  = 3;

    int usable_h = ui->term_h - banner_h - setup_h;
    if (usable_h < 12) usable_h = 12; // best-effort minimum for panels

    // Give more space to the event log area (bottom). Users spend most time there.
    // Keep a reasonable middle area for the side panels.
    int bottom_h = (usable_h * 45) / 100; // ~45%
    int mid_h = usable_h - bottom_h;
    if (mid_h < 6) { mid_h = 6; bottom_h = usable_h - mid_h; }
    if (bottom_h < 6) { bottom_h = 6; mid_h = usable_h - bottom_h; }

    // Dynamic middle-panel split:
    // - On narrow terminals, give more room to the right panel (usually denser text).
    // - On wide terminals, keep a balanced split.
    // This improves stability/readability on small widths.
    int left_w;
    if (ui->term_w < 110) {
        left_w = (ui->term_w * 40) / 100; // ~40/60 split
    } else {
        left_w = ui->term_w / 2;          // 50/50
    }
    // Safety clamps: keep both panels usable.
    const int min_panel_w = 28;
    if (left_w < min_panel_w) left_w = min_panel_w;
    if (ui->term_w - left_w < min_panel_w) left_w = ui->term_w - min_panel_w;
    if (left_w < min_panel_w) left_w = ui->term_w / 2; // fallback if terminal is extremely small
    int right_w = ui->term_w - left_w;

    // IMPORTANT: delwin() frees ncurses internal allocations. If we keep
    // stale (non-NULL) pointers around and later call delwin() again (e.g.
    // on shutdown or the next resize), ncurses may attempt to free an invalid
    // pointer and crash with "free(): invalid pointer".
    if (ui->w_banner) { delwin(ui->w_banner); ui->w_banner = NULL; }
    if (ui->w_setup)  { delwin(ui->w_setup);  ui->w_setup  = NULL; }
    if (ui->w_left)   { delwin(ui->w_left);   ui->w_left   = NULL; }
    if (ui->w_right)  { delwin(ui->w_right);  ui->w_right  = NULL; }
    if (ui->w_bottom) { delwin(ui->w_bottom); ui->w_bottom = NULL; }

    ui->w_banner = newwin(banner_h, ui->term_w, 0, 0);
    ui->w_setup  = newwin(setup_h,  ui->term_w, banner_h, 0);
    ui->w_left   = newwin(mid_h, left_w, banner_h + setup_h, 0);
    ui->w_right  = newwin(mid_h, right_w, banner_h + setup_h, left_w);
    ui->w_bottom = newwin(bottom_h, ui->term_w, banner_h + setup_h + mid_h, 0);

    // If the terminal was minimized or in the middle of a resize, newwin()
    // may fail (return NULL). Never leave partially-created windows around.
    if (!ui->w_banner || !ui->w_setup || !ui->w_left || !ui->w_right || !ui->w_bottom) {
        if (ui->w_banner) { delwin(ui->w_banner); ui->w_banner = NULL; }
        if (ui->w_setup)  { delwin(ui->w_setup);  ui->w_setup  = NULL; }
        if (ui->w_left)   { delwin(ui->w_left);   ui->w_left   = NULL; }
        if (ui->w_right)  { delwin(ui->w_right);  ui->w_right  = NULL; }
        if (ui->w_bottom) { delwin(ui->w_bottom); ui->w_bottom = NULL; }
        ui->force_redraw = true;
        return;
    }

    keypad(stdscr, TRUE);
    keypad(ui->w_bottom, TRUE);
    nodelay(stdscr, TRUE);

    // Force a full redraw after resize/layout changes.
    werase(stdscr);
    clearok(stdscr, TRUE);
    ui->force_redraw = true;

    // Terminator (and some VTE-based terminals) can repaint incrementally during rapid resize,
    // which may cause box borders to disappear until the next keypress. Force a full repaint now.
    endwin();
    refresh();
    clearok(stdscr, TRUE);

    redrawwin(stdscr);
    wnoutrefresh(stdscr);
    if (ui->w_banner) { redrawwin(ui->w_banner); wnoutrefresh(ui->w_banner); }
    if (ui->w_setup)  { redrawwin(ui->w_setup);  wnoutrefresh(ui->w_setup);  }
    if (ui->w_left)   { redrawwin(ui->w_left);   wnoutrefresh(ui->w_left);   }
    if (ui->w_right)  { redrawwin(ui->w_right);  wnoutrefresh(ui->w_right);  }
    if (ui->w_bottom) { redrawwin(ui->w_bottom); wnoutrefresh(ui->w_bottom); }

    doupdate();

}

ui_t* ui_create_with_geo(app_options_t* opts, scanner_t* scanner, logger_t* logger, capture_t* cap, geo_ctx_t* geo) {
    ui_t* ui = (ui_t*)calloc(1, sizeof(ui_t));
    if (!ui) return NULL;
    ui->opts = opts;
    ui->scanner = scanner;
    ui->logger = logger;
    ui->cap = cap;
    ui->geo = geo;
    ui->scroll = 0;
    ui->snap_left = NULL;
    ui->snap_left_cap_lines = 0;
    ui->snap_bottom = NULL;
    ui->snap_bottom_cap_lines = 0;
    ui->last_recent_gen = 0;
    ui->last_events_gen = 0;
    ui->last_risk_mask = 0;
    ui->last_type_mask = 0;
    ui->last_scroll = (size_t)-1;
    ui->force_redraw = true;

    ui->last_alert_ts = 0;
    ui->last_alert_risk = RISK_LOW;
    ui->alert_badge_until = 0;
    ui->fast_refresh_until = 0;
    ui->alert_lock_enabled = true;

    initscr();
    signal(SIGWINCH, on_winch);
    // Do not override SIGTSTP (Ctrl+Z); leave default behavior.
    // On resume, only set flags; actual ncurses calls happen in the main loop.
    signal(SIGCONT, on_cont);
    // Make ncurses behave well over SSH/remote terminals.
    // - mouse support is best-effort (works on xterm, tmux, many terminals)
    // - escape delay lowered so function keys feel snappy over higher latency links
    set_escdelay(25);
    mouseinterval(0);
    mousemask(ALL_MOUSE_EVENTS, NULL);
    if (has_colors()) {
        start_color();
        use_default_colors();
        init_pair(CP_RISK_LOW, COLOR_GREEN, -1);
        init_pair(CP_RISK_MEDIUM, COLOR_YELLOW, -1);
        init_pair(CP_RISK_HIGH, COLOR_RED, -1);
        init_pair(CP_STATUS_ON, COLOR_GREEN, -1);
        init_pair(CP_STATUS_OFF, COLOR_RED, -1);
        // Attack type hints
        init_pair(CP_TYPE_SCAN, COLOR_CYAN, -1);
        init_pair(CP_TYPE_DDOS, COLOR_MAGENTA, -1);
        init_pair(CP_TYPE_HTTP, COLOR_YELLOW, -1);
    }
    cbreak();
    noecho();
    curs_set(0);

    relayout(ui);
    return ui;
}

ui_t* ui_create(app_options_t* opts, scanner_t* scanner, logger_t* logger, capture_t* cap) {
    return ui_create_with_geo(opts, scanner, logger, cap, NULL);
}

void ui_destroy(ui_t* ui) {
    if (!ui) return;
    if (ui->w_banner) { delwin(ui->w_banner); ui->w_banner = NULL; }
    if (ui->w_setup)  { delwin(ui->w_setup);  ui->w_setup  = NULL; }
    if (ui->w_left)   { delwin(ui->w_left);   ui->w_left   = NULL; }
    if (ui->w_right)  { delwin(ui->w_right);  ui->w_right  = NULL; }
    if (ui->w_bottom) { delwin(ui->w_bottom); ui->w_bottom = NULL; }
    free(ui->snap_left);
    free(ui->snap_bottom);
    endwin();
    free(ui);
}

static void do_ddos_analysis(struct ui* ui) {
    if (!ui || !ui->scanner || !ui->logger) return;

    const size_t MAX = 256;
    ddos_stat_t st[MAX];
    size_t n = scanner_ddos_snapshot(ui->scanner, st, MAX);
    time_t now = time(NULL);

    // Heuristics (best-effort): high packet rate / SYN flood / UDP flood.
    double total_pps = 0.0;
    size_t cand = 0;
    for (size_t i=0;i<n;i++) {
        double dur = difftime(now, st[i].first_ts);
        if (dur < 1.0) dur = 1.0;
        double pps = (double)st[i].pkt_count / dur;
        total_pps += pps;
        bool is_cand = (pps >= 200.0) || (st[i].tcp_syn >= 500) || (st[i].udp_pkt >= 800);
        if (is_cand) cand++;
    }

    bool likely_ddos = (cand >= 3 && total_pps >= 800.0) || (cand >= 6) || (total_pps >= 1500.0);

    // Build report lines
    size_t cap = 128 + n;
    char** lines = (char**)calloc(cap, sizeof(char*));
    size_t ln = 0;
    {
        char hdr[256];
        snprintf(hdr, sizeof(hdr), "Analisi DDoS (F8) - attivi: %zu  sospetti: %zu  totale~%.0f pkt/s  ESITO: %s",
                 n, cand, total_pps, likely_ddos ? "PROBABILE DDOS" : "nessun pattern forte");
        lines[ln++] = strdup(hdr);
        lines[ln++] = strdup("");
        lines[ln++] = strdup("Criteri: pkt/s>=200 oppure SYN>=500 oppure UDP>=800 (durata breve). I sospetti vengono loggati come CRITICAL.");
        lines[ln++] = strdup("");
    }

    for (size_t i=0;i<n;i++) {
        double dur = difftime(now, st[i].first_ts);
        if (dur < 1.0) dur = 1.0;
        double pps = (double)st[i].pkt_count / dur;
        bool is_cand = (pps >= 200.0) || (st[i].tcp_syn >= 500) || (st[i].udp_pkt >= 800);

        char row[512];
        snprintf(row, sizeof(row), "%s  dur:%.0fs  pkt:%u  ~%.0f pkt/s  SYN:%u ACK:%u UDP:%u ICMP:%u  ports~%u%s",
                 st[i].ip, dur, st[i].pkt_count, pps, st[i].tcp_syn, st[i].tcp_ack, st[i].udp_pkt, st[i].icmp_pkt, st[i].unique_ports,
                 is_cand ? "  <== SUSPECT" : "");
        if (ln < cap) lines[ln++] = strdup(row);

        if (is_cand) {
            // Log a derived CRITICAL event and therefore update JSONL.
            scan_event_t ev;
            memset(&ev, 0, sizeof(ev));
            snprintf(ev.ip, sizeof(ev.ip), "%s", st[i].ip);
            ev.start_ts = st[i].first_ts;
            ev.end_ts = now;
            if (st[i].tcp_syn >= 500) snprintf(ev.scan_type, sizeof(ev.scan_type), "DDOS SYN flood");
            else if (st[i].udp_pkt >= 800) snprintf(ev.scan_type, sizeof(ev.scan_type), "DDOS UDP flood");
            else snprintf(ev.scan_type, sizeof(ev.scan_type), "DDOS suspected");
            ev.risk = RISK_CRITICAL;

            // Enrich JSON fields (hostname + geo) so the dashboard map isn't empty.
            (void)reverse_dns(ev.ip, ev.hostname, sizeof(ev.hostname));
            if (ui->geo && ui->opts && ui->opts->geo_enabled) {
                (void)geo_lookup_ip(ui->geo, ev.ip, &ev);
            }
            logger_push_event(ui->logger, &ev);
        }
    }

    if (ln == 0) {
        const char* msg[] = { "Nessun dato disponibile.", "" };
        popup_center("LOG DDOS", msg, 2);
    } else {
        popup_scroll("LOG DDOS", lines, ln);
    }
    free_lines(lines, ln);
}

static int mouse_hit_footer_key(struct ui* ui, const MEVENT* ev) {
    if (!ui || !ev) return ERR;
    // We only react to a simple left click.
    if (!(ev->bstate & (BUTTON1_CLICKED | BUTTON1_RELEASED | BUTTON1_PRESSED))) return ERR;
    for (int i = 0; i < ui->footer_btn_n; i++) {
        if (ev->y == ui->footer_btn[i].y && ev->x >= ui->footer_btn[i].x1 && ev->x <= ui->footer_btn[i].x2) {
            return ui->footer_btn[i].key;
        }
    }
    return ERR;
}

void ui_run(ui_t* ui) {
    if (!ui) return;

    time_t last_tick = time(NULL);

    while (1) {
        // When the terminal is minimized some emulators report 0x0 (or tiny sizes).
        // Relying only on ncurses' LINES/COLS can be racy: some terminals update ioctl(TIOCGWINSZ)
        // before ncurses refreshes its internal size variables. Use ioctl as the source of truth
        // for "is it safe to draw?" and fall back to LINES/COLS if ioctl fails.
        int io_h = 0, io_w = 0;
        int from_ioctl = term_size_ioctl(&io_h, &io_w);
        // Terminator/VTE minimize behavior: ioctl reports 0x0, but ncurses may still
        // believe the previous size is valid (LINES/COLS unchanged). Performing *any*
        // ncurses drawing in this state can lead to segfaults inside ncurses.
        //
        // So: if ioctl succeeds and returns 0x0, treat the terminal as minimized and
        // do not call erase()/refresh()/getch(). Just wait for a resize (SIGWINCH) and
        // re-enter the normal rendering path when dimensions become > 0.
        // If ioctl succeeds, trust it fully.
        // On Terminator/VTE, minimize can yield 0x0 (or tiny sizes like 1x1).
        // Calling *any* ncurses routine while the real terminal is < minimum
        // can crash inside ncurses (free()/segfault) due to an inconsistent
        // internal screen state.
        if (from_ioctl && (io_h < 5 || io_w < 20)) {
            // Keep CPU low while minimized/tiny.
            usleep(150000);
            continue;
        }
        // If ioctl succeeded and returned 0x0, the terminal is minimized.
        // Treat it as unsafe to draw, even if ncurses still thinks LINES/COLS are large.
        int safe_h = (from_ioctl ? io_h : ((io_h > 0) ? io_h : LINES));
        int safe_w = (from_ioctl ? io_w : ((io_w > 0) ? io_w : COLS));

        // Avoid full ncurses window ops when too small. Show a minimal overlay and wait.
        // Only reach this branch when ioctl reports a usable size.
        // Still guard against pathological ncurses state; in that case, avoid
        // drawing and wait for the next resize.
        if (safe_h < 5 || safe_w < 20 || LINES < 5 || COLS < 20) {
            usleep(120000);
            continue;
        }

        // If we were backgrounded/foregrounded, force a full repaint in a safe context.
        if (g_need_full_redraw) {
            g_need_full_redraw = 0;
            clearok(stdscr, TRUE);
            ui->force_redraw = true;
        }

        // Resize handling: rely on SIGWINCH + ioctl size (robust across tmux/SSH).
        if (g_need_resize) {
            g_need_resize = 0;
            int h, w;
            (void)term_size_ioctl(&h, &w);
            if (h > 0 && w > 0 && (h != ui->term_h || w != ui->term_w)) {
                relayout(ui);
            } else {
                // Even if size didn't change, force repaint to restore borders.
                clearok(stdscr, TRUE);
                ui->force_redraw = true;
            }
        } else {
            // Proactive check (some terminals miss SIGWINCH/KEY_RESIZE)
            int h, w;
            (void)term_size_ioctl(&h, &w);
            if (h != ui->term_h || w != ui->term_w) {
                if (h < 5 || w < 20) {
                    // Terminal is minimized or too small; skip relayout to avoid ncurses crashes.
                } else {
                    relayout(ui);
                }
            }
        }

        int ch = getch();
        // Some ncurses implementations deliver a synthetic KEY_RESIZE event instead of SIGWINCH.
        if (ch == KEY_RESIZE) {
            g_need_resize = 1;
            ui->force_redraw = true;
            // Don't process this as a real keypress.
            continue;
        }
        if (ch != ERR) {
            if (ch == KEY_MOUSE) {
                MEVENT ev;
                if (getmouse(&ev) == OK) {
                    int fk = mouse_hit_footer_key(ui, &ev);
                    if (fk != ERR) ch = fk;
                    else {
                        // Mouse scrolling support for the main events pane (Log eventi).
                        // - Wheel over the bottom pane scrolls.
                        // - Clicking on the scrollbar jumps.
                        int by, bx, bh, bw;
                        getbegyx(ui->w_bottom, by, bx);
                        getmaxyx(ui->w_bottom, bh, bw);

                        // Convert to bottom-window local coords.
                        int wy = ev.y - by;
                        int wx = ev.x - bx;

                        // Wheel scrolling (ignore footer row).
                        if (wx >= 0 && wx < bw && wy >= 0 && wy < bh-1) {
                            if (ev.bstate & BUTTON4_PRESSED) {
                                if (ui->scroll > 0) ui->scroll--;
                                ui->force_redraw = true;
                            } else if (ev.bstate & BUTTON5_PRESSED) {
                                ui->scroll++;
                                ui->force_redraw = true;
                            }
                        }

                        // Click on scrollbar track (inside border, column w-2).
                        if (ev.bstate & (BUTTON1_CLICKED | BUTTON1_PRESSED | BUTTON1_RELEASED)) {
                            // Determine if the synthetic alert row is visible (affects start_row).
                            bool show_alert = false;
                            char alert_ev[SNAP_LINE_LEN];
                            risk_level_t alert_risk = RISK_LOW;
                            time_t alert_ts = 0;
                            if (logger_get_recent_alert(ui->logger, RISK_CRITICAL, 30,
                                                       alert_ev, sizeof(alert_ev), &alert_risk, &alert_ts)) {
                                (void)alert_risk; (void)alert_ts;
                                show_alert = true;
                            }
                            int start_row = 1 + (show_alert ? 1 : 0);
                            int content_h = (bh - 2) - start_row;
                            if (content_h > 1) {
                                int track_x = bw - 2;
                                if (wx == track_x && wy >= start_row && wy < start_row + content_h) {
                                    // Ask logger how many total lines exist (view-filtered).
                                    size_t total = 0;
                                    char tmp[SNAP_LINE_LEN];
                                    (void)logger_events_snapshot(ui->logger, tmp, SNAP_LINE_LEN, 1, ui->scroll, &total);

                                    size_t shown = (size_t)content_h;
                                    if (total > shown) {
                                        size_t max_scroll = total - shown;
                                        int rel = wy - start_row;
                                        size_t ns = (content_h > 1) ? (size_t)((rel * (int)max_scroll) / (content_h - 1)) : 0;
                                        if (ns > max_scroll) ns = max_scroll;
                                        ui->scroll = ns;
                                        ui->force_redraw = true;
                                    } else {
                                        ui->scroll = 0;
                                        ui->force_redraw = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if (ch == KEY_RESIZE) {
                int h, w;
                (void)term_size_ioctl(&h, &w);
                if (h < 5 || w < 20) {
                    // Minimized/too small: ignore until restored.
                    ui->force_redraw = true;
                    continue;
                }
                relayout(ui);
            } else if (ch == KEY_F(1)) {
                // Show README instead of opening terminal/website help.
                size_t rn = 0;
                char** rl = read_text_file_lines("README.md", &rn);
                if (!rl) rl = read_text_file_lines("../README.md", &rn);
                if (!rl) {
                    const char* msg[] = { "README.md non trovato.", "Esegui il programma dalla cartella NetSkyMonitor/.", "" };
                    popup_center("README", msg, 3);
                } else {
                    popup_scroll("README", rl, rn);
                    free_lines(rl, rn);
                }
                // Ensure the underlying UI is fully repainted after closing popups.
                clearok(stdscr, TRUE);
                ui->force_redraw = true;
            } else if (ch == KEY_F(2)) {
                // UTILS: small multi-action menu
                int sel = popup_utils_menu(ui->opts->sound, ui->opts->paused, ui->opts->realtime_latest_ips, ui->opts->apache_http_flood);
                if (sel == 1) {
                    // ABILITA BEEP
                    ui->opts->sound = !ui->opts->sound;
                } else if (sel == 2) {
                    // PULISCI
                    logger_clear_events(ui->logger);
                    logger_clear_recent(ui->logger);
                    ui->scroll = 0;
                } else if (sel == 3) {
                    // METTI IN PAUSA
                    ui->opts->paused = !ui->opts->paused;
                    if (ui->cap) capture_set_paused(ui->cap, ui->opts->paused);
                } else if (sel == 4) {
                    // ULTIMI IP LIVE
                    ui->opts->realtime_latest_ips = !ui->opts->realtime_latest_ips;
                } else if (sel == 5) {
                    // APACHE HTTP FLOOD
                    ui->opts->apache_http_flood = !ui->opts->apache_http_flood;
                }
                clearok(stdscr, TRUE);
                ui->force_redraw = true;
            } else if (ch == KEY_F(3)) {
                // LOG LVL
                log_level_t lvl = popup_log_level(ui->opts->log_level);
                ui->opts->log_level = lvl;
                scanner_set_log_level(ui->scanner, lvl);
                clearok(stdscr, TRUE);
                ui->force_redraw = true;
            } else if (ch == KEY_F(4)) {
                // RISK TYPE
                uint8_t cur = logger_get_risk_mask(ui->logger);
                uint8_t sel = popup_risk_selector(cur);
                logger_set_risk_mask(ui->logger, sel);
                ui->scroll = 0;
                clearok(stdscr, TRUE);
                ui->force_redraw = true;
            } else if (ch == KEY_F(5)) {
                // ATTACK TYPE (view filter)
                uint8_t cur = logger_get_type_mask(ui->logger);
                uint8_t sel = popup_attack_type(ui->logger, cur);
                logger_set_type_mask(ui->logger, sel);
                ui->opts->event_type_mask = sel;
                ui->scroll = 0;
                clearok(stdscr, TRUE);
                ui->force_redraw = true;
            } else if (ch == KEY_F(6)) {
                // DDOS LOG: detailed DDoS analysis + mark suspects as CRITICAL (updates JSONL via logger)
                do_ddos_analysis(ui);
                clearok(stdscr, TRUE);
                ui->force_redraw = true;
            } else if (ch == KEY_F(7)) {
                // NET TYPE
                uint8_t cur = 0;
                if (ui->opts->monitor_private) cur |= NET_MASK_PRIVATE;
                if (ui->opts->monitor_public)  cur |= NET_MASK_PUBLIC;
                uint8_t sel = popup_net_type(cur);
                ui->opts->monitor_private = (sel & NET_MASK_PRIVATE) != 0;
                ui->opts->monitor_public  = (sel & NET_MASK_PUBLIC)  != 0;
                if (ui->cap) {
                    capture_set_monitor_private(ui->cap, ui->opts->monitor_private);
                    capture_set_monitor_public(ui->cap, ui->opts->monitor_public);
                }
                clearok(stdscr, TRUE);
                ui->force_redraw = true;
            } else if (ch == KEY_F(8)) {
                // WEB: open dashboard (best-effort: starts server if present)
                open_dashboard_web(ui, logger_get_jsonl_path(ui->logger));
            } else if (ch == KEY_F(9)) {
                // ESCI
                break;
            } else if (ch == KEY_UP) {
                if (ui->scroll > 0) ui->scroll--;
            } else if (ch == KEY_DOWN) {
                ui->scroll++;
            } else if (ch == KEY_PPAGE) {
                ui->scroll = (ui->scroll > 10) ? (ui->scroll - 10) : 0;
            } else if (ch == KEY_NPAGE) {
                ui->scroll += 10;
            }
        }

        // periodic refresh + expire scans
        time_t now = time(NULL);
        if (now != last_tick) {
            last_tick = now;
        }

        uint64_t recent_gen = logger_get_recent_gen(ui->logger);
        uint64_t events_gen = logger_get_events_gen(ui->logger);
        uint8_t  mask = logger_get_risk_mask(ui->logger);
        uint8_t  tmask = logger_get_type_mask(ui->logger);

// ALERT LOCK / fast-path: if a HIGH/CRITICAL arrives, surface it immediately.
{
    char alert_line[SNAP_LINE_LEN];
    risk_level_t ar = RISK_LOW;
    time_t ats = 0;
    if (logger_get_recent_alert(ui->logger, RISK_HIGH, 3, alert_line, sizeof(alert_line), &ar, &ats)) {
        if (ats > ui->last_alert_ts) {
            ui->last_alert_ts = ats;
            ui->last_alert_risk = ar;
            ui->alert_badge_until = now + 5;     // badge for 5s
            ui->fast_refresh_until = now + 3;    // faster redraw for 3s
            ui->force_redraw = true;

           
            // Audible/visual alert when a NEW HIGH/CRITICAL event arrives.
            // Using ncurses beep() is more reliable than '\a' when TUI is active.
            if (ui->opts && ui->opts->sound) {
                beep();
                if (ar == RISK_CRITICAL) flash();
            }
 // CRITICAL: if user is scrolled, jump back to top to show newest immediately.
            if (ui->alert_lock_enabled && ar == RISK_CRITICAL && ui->scroll > 0) {
                ui->scroll = 0;
            }
        }
    }
}

        bool left_dirty = ui->force_redraw || (recent_gen != ui->last_recent_gen) || (mask != ui->last_risk_mask) || (tmask != ui->last_type_mask);
        bool bottom_dirty = ui->force_redraw || (events_gen != ui->last_events_gen) || (mask != ui->last_risk_mask) || (tmask != ui->last_type_mask) || (ui->scroll != ui->last_scroll);

        draw_banner(ui);
        draw_setup(ui);
        if (left_dirty) {
            draw_left(ui);
            ui->last_recent_gen = recent_gen;
        }
        draw_right(ui);
        if (bottom_dirty) {
            draw_bottom(ui);
            ui->last_events_gen = events_gen;
            ui->last_scroll = ui->scroll;
        }
        ui->last_risk_mask = mask;
        ui->last_type_mask = tmask;
        ui->force_redraw = false;

        napms((time(NULL) < ui->fast_refresh_until) ? 20 : 120);
    }
}
