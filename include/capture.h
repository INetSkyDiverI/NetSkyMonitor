#pragma once

#include <stdbool.h>
#include "scanner.h"

typedef struct capture capture_t;

capture_t* capture_start(const char* ifname, scanner_t* scanner);
void capture_stop(capture_t* cap);
const char* capture_last_error(void);

void capture_set_paused(capture_t* cap, bool paused);

// If disabled, ignores packets whose source IP is private (RFC1918/CGNAT/link-local/loopback).
void capture_set_monitor_private(capture_t* cap, bool enabled);

// If disabled, ignores packets whose source IP is public (non-private).
void capture_set_monitor_public(capture_t* cap, bool enabled);
