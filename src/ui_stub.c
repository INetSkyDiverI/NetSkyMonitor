#include "ui.h"
#include <stdio.h>
#include <stdlib.h>

// Stub UI when ncurses headers/libs are not available.
// The binary still builds and can be used for non-interactive runs.

struct ui {
    app_options_t* opts;
};

ui_t* ui_create(app_options_t* opts, scanner_t* scanner, logger_t* logger, capture_t* cap) {
    (void)scanner; (void)logger; (void)cap;
    ui_t* u = (ui_t*)calloc(1, sizeof(ui_t));
    if (!u) return NULL;
    u->opts = opts;
    return u;
}

ui_t* ui_create_with_geo(app_options_t* opts, scanner_t* scanner, logger_t* logger, capture_t* cap, geo_ctx_t* geo) {
    (void)geo;
    return ui_create(opts, scanner, logger, cap);
}

void ui_destroy(ui_t* ui) {
    free(ui);
}

void ui_run(ui_t* ui) {
    (void)ui;
    fprintf(stderr, "[NetSkyMonitor] ncurses not available: TUI disabled.\\n");
    fprintf(stderr, "Install ncurses development package (e.g. libncursesw5-dev) to enable the TUI.\\n");
}
