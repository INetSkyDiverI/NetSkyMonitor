#pragma once

#include "common.h"
#include "scanner.h"
#include "logger.h"
#include "capture.h"
#include "geo.h"

typedef struct ui ui_t;

ui_t* ui_create(app_options_t* opts, scanner_t* scanner, logger_t* logger, capture_t* cap);
// Optional: pass geo ctx to enrich events generated inside the UI (e.g., F8 DDoS).
ui_t* ui_create_with_geo(app_options_t* opts, scanner_t* scanner, logger_t* logger, capture_t* cap, geo_ctx_t* geo);
void ui_destroy(ui_t* ui);

// Runs UI loop; returns when user exits.
void ui_run(ui_t* ui);

