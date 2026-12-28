#pragma once

#include <stdbool.h>
#include "common.h"

typedef struct geo_ctx geo_ctx_t;

// mmdb_path e.g. ./GeoLite2-City.mmdb
geo_ctx_t* geo_init(const char* mmdb_path);
void geo_free(geo_ctx_t* ctx);

// fills event->city/country/lat/lon and has_geo
bool geo_lookup_ip(geo_ctx_t* ctx, const char* ip, scan_event_t* event);

