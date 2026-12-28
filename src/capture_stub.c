#include "capture.h"
#include <stdlib.h>

// Stub implementation when libpcap headers/libs are not available.
// The rest of the program (log-based monitors, TUI, etc.) continues to work.

struct capture { bool dummy; };

capture_t* capture_start(const char* ifname, scanner_t* scanner) {
    (void)ifname; (void)scanner;
    return NULL;
}

const char* capture_last_error(void) {
    return "libpcap not available in this build";
}

void capture_stop(capture_t* cap) {
    free(cap);
}

void capture_set_paused(capture_t* cap, bool paused) {
    (void)cap; (void)paused;
}

void capture_set_monitor_private(capture_t* cap, bool enabled) {
    (void)cap; (void)enabled;
}

void capture_set_monitor_public(capture_t* cap, bool enabled) {
    (void)cap; (void)enabled;
}
