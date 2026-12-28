#include "geo.h"
#include <stdlib.h>

// Stub implementation when libmaxminddb headers/libs are not available.

struct geo_ctx { int dummy; };

geo_ctx_t* geo_init(const char* mmdb_path) {
    (void)mmdb_path;
    return NULL;
}

void geo_free(geo_ctx_t* ctx) {
    free(ctx);
}

bool geo_lookup_ip(geo_ctx_t* ctx, const char* ip, scan_event_t* event) {
    (void)ctx; (void)ip;
    if (event) event->has_geo = false;
    return false;
}
