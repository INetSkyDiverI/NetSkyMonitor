#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "common.h"

typedef struct logger logger_t;

logger_t* logger_create(const char* jsonl_path);
void logger_destroy(logger_t* lg);

void logger_set_filter_high_risk(logger_t* lg, bool enabled);
bool logger_get_filter_high_risk(logger_t* lg);

// Legacy toggle kept for compatibility. With the new design, the logger always stores all events;
// this flag only affects the UI/view filter (equivalent to setting the mask to HIGH+CRITICAL).
void logger_set_highrisk_only(logger_t* lg, bool enabled);
bool logger_get_highrisk_only(logger_t* lg);

// Multi-select risk filter (bitmask). Controls which events are *shown* in UI snapshots (not storage).
// Default: RISK_MASK_ALL
void logger_set_risk_mask(logger_t* lg, uint8_t mask);
uint8_t logger_get_risk_mask(logger_t* lg);

// Multi-select event-type filter (bitmask). Controls which events are *shown* in UI snapshots (not storage).
// Default: EVT_MASK_ALL
void logger_set_type_mask(logger_t* lg, uint8_t mask);
uint8_t logger_get_type_mask(logger_t* lg);

void logger_clear_events(logger_t* lg);
void logger_clear_recent(logger_t* lg);

// Push a completed scan event to in-memory buffers and JSONL.
void logger_push_event(logger_t* lg, const scan_event_t* ev);

// UI snapshots
size_t logger_recent_snapshot(logger_t* lg, char* out_lines, size_t line_len, size_t max_lines);

// Like logger_recent_snapshot but filters entries to the last `window_seconds` from "now".
// If prioritize_high is true, HIGH/CRITICAL are returned first (then by newest).
// NOTE: this is a *view* function; it does not affect what is stored.
size_t logger_recent_snapshot_window(logger_t* lg,
                                    char* out_lines,
                                    size_t line_len,
                                    size_t max_lines,
                                    uint32_t window_seconds,
                                    bool prioritize_high);

// Returns how many "recent" lines match the current (risk/type) view filters
// within the last `window_seconds`.
size_t logger_recent_count_window(logger_t* lg, uint32_t window_seconds);

// Counts matching entries in the RECENT buffer by event-type category over a time window.
// The current *risk* view filter is applied; the current *type* view filter is NOT applied.
// `out_counts` must have at least 7 elements, ordered as:
//   SCAN, DDOS, HTTP_FLOOD, WEB_SHELL, WEB_ATTACK, BRUTE_WEB_LOGIN, SSH_BRUTEFORCE
void logger_recent_type_counts_window(logger_t* lg, uint32_t window_seconds, size_t* out_counts, size_t out_counts_len);
size_t logger_events_snapshot(logger_t* lg, char* out_lines, size_t line_len, size_t max_lines, size_t scroll, size_t* total_lines);

// Monotonic counters incremented whenever the corresponding buffer changes.
// Useful for UI to avoid unnecessary redraw work.
uint64_t logger_get_recent_gen(logger_t* lg);
uint64_t logger_get_events_gen(logger_t* lg);

// Returns true if a HIGH/CRITICAL (or higher, depending on min_risk) event was seen within
// the last `within_seconds` (wall-clock time, based on event end_ts).
// Copies the most recent matching event line into out_line (may be NULL).
// Thread-safe.
bool logger_get_recent_alert(logger_t* lg,
                            risk_level_t min_risk,
                            uint32_t within_seconds,
                            char* out_line,
                            size_t out_line_sz,
                            risk_level_t* out_risk,
                            time_t* out_ts);

// Returns the JSONL output path (may be NULL if disabled).
const char* logger_get_jsonl_path(logger_t* lg);

