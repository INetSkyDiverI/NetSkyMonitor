#include "geo.h"

#include <maxminddb.h>
#include <stdlib.h>
#include <string.h>

struct geo_ctx {
    MMDB_s mmdb;
    bool ok;
};

geo_ctx_t* geo_init(const char* mmdb_path) {
    geo_ctx_t* ctx = (geo_ctx_t*)calloc(1, sizeof(geo_ctx_t));
    if (!ctx) return NULL;
    int status = MMDB_open(mmdb_path, MMDB_MODE_MMAP, &ctx->mmdb);
    if (status != MMDB_SUCCESS) {
        ctx->ok = false;
    } else {
        ctx->ok = true;
    }
    return ctx;
}

void geo_free(geo_ctx_t* ctx) {
    if (!ctx) return;
    if (ctx->ok) MMDB_close(&ctx->mmdb);
    free(ctx);
}

static void copy_utf8_str(MMDB_entry_data_s* data, char* out, size_t out_sz) {
    if (!data || !data->has_data) return;
    if (data->type != MMDB_DATA_TYPE_UTF8_STRING) return;
    size_t n = data->data_size < (out_sz - 1) ? data->data_size : (out_sz - 1);
    memcpy(out, data->utf8_string, n);
    out[n] = '\0';
}

bool geo_lookup_ip(geo_ctx_t* ctx, const char* ip, scan_event_t* ev) {
    if (!ctx || !ctx->ok || !ip || !ev) return false;

    int gai_error = 0;
    int mmdb_error = 0;
    MMDB_lookup_result_s res = MMDB_lookup_string(&ctx->mmdb, ip, &gai_error, &mmdb_error);
    if (gai_error != 0 || mmdb_error != MMDB_SUCCESS) return false;
    if (!res.found_entry) return false;

    ev->city[0] = 0;
    ev->country[0] = 0;
    ev->latitude = 0.0;
    ev->longitude = 0.0;
    ev->has_geo = false;

    MMDB_entry_data_s data;
    // City name (en)
    if (MMDB_get_value(&res.entry, &data, "city", "names", "en", NULL) == MMDB_SUCCESS) {
        copy_utf8_str(&data, ev->city, sizeof(ev->city));
    }
    // Country name (en)
    if (MMDB_get_value(&res.entry, &data, "country", "names", "en", NULL) == MMDB_SUCCESS) {
        copy_utf8_str(&data, ev->country, sizeof(ev->country));
    }
    if (MMDB_get_value(&res.entry, &data, "location", "accuracy_radius", NULL) == MMDB_SUCCESS &&
        data.has_data && data.type == MMDB_DATA_TYPE_UINT16) {
        ev->accuracy_radius_km = data.uint16;
    }
    // Lat/Lon
    if (MMDB_get_value(&res.entry, &data, "location", "latitude", NULL) == MMDB_SUCCESS) {
        if (data.has_data && (data.type == MMDB_DATA_TYPE_DOUBLE || data.type == MMDB_DATA_TYPE_FLOAT)) {
            ev->latitude = (data.type == MMDB_DATA_TYPE_DOUBLE) ? data.double_value : data.float_value;
        }
    }
    if (MMDB_get_value(&res.entry, &data, "location", "longitude", NULL) == MMDB_SUCCESS) {
        if (data.has_data && (data.type == MMDB_DATA_TYPE_DOUBLE || data.type == MMDB_DATA_TYPE_FLOAT)) {
            ev->longitude = (data.type == MMDB_DATA_TYPE_DOUBLE) ? data.double_value : data.float_value;
        }
    }

    if (ev->city[0] || ev->country[0]) ev->has_geo = true;
    // If we got coordinates but no names, still mark geo.
    if (!ev->has_geo && (ev->latitude != 0.0 || ev->longitude != 0.0)) ev->has_geo = true;

    return ev->has_geo;
}
