#pragma once

#include "common.h"

#include <pthread.h>
#include <signal.h>

typedef struct logger logger_t;
typedef struct geo_ctx geo_ctx_t;

typedef struct {
    logger_t* logger;
    geo_ctx_t* geo;
    app_options_t* opts;
    volatile sig_atomic_t* stop_flag;
} apache_monitor_ctx_t;

// Start a best-effort Apache access log monitor thread.
// If opts->apache_http_flood is false or opts->apache_access_log is empty,
// the thread will exit immediately.
int apache_monitor_start(pthread_t* out_thread, const apache_monitor_ctx_t* ctx);
