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
} ssh_monitor_ctx_t;

// Start a best-effort SSH auth log monitor thread.
// If opts->ssh_bruteforce is false or opts->ssh_auth_log is empty,
// the thread will exit immediately.
int ssh_monitor_start(pthread_t* out_thread, const ssh_monitor_ctx_t* ctx);
