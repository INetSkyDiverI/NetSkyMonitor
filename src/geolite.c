#include "geolite.h"

#include <maxminddb.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>
#include <stdlib.h>
#include <errno.h>
#include <limits.h>
#include <unistd.h>

static void safe_copy(char *dst, size_t dstsz, const char *src) {
    if (!dst || dstsz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strnlen(src, dstsz - 1);
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void make_db_path(char *out, size_t outsz, const char *program_path) {
    // Prefer directory of executable; fallback to current working directory
    char resolved[PATH_MAX];
    const char *base = program_path;
    if (program_path && realpath(program_path, resolved)) {
        base = resolved;
    }

    char *tmp = strdup(base ? base : "");
    if (tmp && strlen(tmp) > 0) {
        char *dir = dirname(tmp);
        size_t need = strlen(dir) + strlen("/GeoLite2-City.mmdb") + 1;
        if (need > outsz) { out[0] = '\0'; free(tmp); return; }
        snprintf(out, outsz, "%s/GeoLite2-City.mmdb", dir);
        free(tmp);
        return;
    }
    if (tmp) free(tmp);

    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd))) {
        size_t need = strlen(cwd) + strlen("/GeoLite2-City.mmdb") + 1;
        if (need > outsz) { out[0] = '\0'; return; }
        snprintf(out, outsz, "%s/GeoLite2-City.mmdb", cwd);
    } else {
        snprintf(out, outsz, "./GeoLite2-City.mmdb");
    }
}

bool geolite_init(geolite_t *g, const char *program_path) {
    if (!g) return false;
    memset(g, 0, sizeof(*g));

    make_db_path(g->db_path, sizeof(g->db_path), program_path);

    MMDB_s *db = calloc(1, sizeof(MMDB_s));
    if (!db) return false;

    int status = MMDB_open(g->db_path, MMDB_MODE_MMAP, db);
    if (MMDB_SUCCESS != status) {
        // Disable geolocation if DB missing/unreadable
        free(db);
        g->enabled = false;
        g->mmdb = NULL;
        return false;
    }

    g->enabled = true;
    g->mmdb = db;
    return true;
}

void geolite_close(geolite_t *g) {
    if (!g) return;
    if (g->mmdb) {
        MMDB_close((MMDB_s*)g->mmdb);
        free(g->mmdb);
        g->mmdb = NULL;
    }
    g->enabled = false;
}

static bool get_utf8_string(MMDB_entry_s *entry, const char **out, size_t *out_len, const char *path0, const char *path1, const char *path2) {
    MMDB_entry_data_s data;
    int st = MMDB_get_value(entry, &data, path0, path1, path2, NULL);
    if (st != MMDB_SUCCESS || !data.has_data || data.type != MMDB_DATA_TYPE_UTF8_STRING) return false;
    *out = data.utf8_string;
    if (out_len) *out_len = data.data_size;
    return true;
}

static bool get_double(MMDB_entry_s *entry, double *out, const char *path0, const char *path1) {
    MMDB_entry_data_s data;
    int st = MMDB_get_value(entry, &data, path0, path1, NULL);
    if (st != MMDB_SUCCESS || !data.has_data) return false;
    if (data.type == MMDB_DATA_TYPE_DOUBLE) { *out = data.double_value; return true; }
    if (data.type == MMDB_DATA_TYPE_FLOAT) { *out = (double)data.float_value; return true; }
    return false;
}

bool geolite_lookup(geolite_t *g, const char *ip, location_info_t *out_loc) {
    if (!out_loc) return false;
    memset(out_loc, 0, sizeof(*out_loc));

    if (!g || !g->enabled || !g->mmdb || !ip) return false;

    int gai_error = 0;
    int mmdb_error = 0;
    MMDB_lookup_result_s res = MMDB_lookup_string((MMDB_s*)g->mmdb, ip, &gai_error, &mmdb_error);
    if (gai_error != 0 || mmdb_error != MMDB_SUCCESS || !res.found_entry) return false;

    const char *city = NULL;
    const char *country = NULL;
    size_t city_len = 0, country_len = 0;

    if (get_utf8_string(&res.entry, &city, &city_len, "city", "names", "en")) {
        char buf[NSM_MAX_LOC_STR];
        size_t n = city_len < sizeof(buf)-1 ? city_len : sizeof(buf)-1;
        memcpy(buf, city, n); buf[n] = '\0';
        safe_copy(out_loc->city, sizeof(out_loc->city), buf);
    }

    if (get_utf8_string(&res.entry, &country, &country_len, "country", "names", "en")) {
        char buf[NSM_MAX_LOC_STR];
        size_t n = country_len < sizeof(buf)-1 ? country_len : sizeof(buf)-1;
        memcpy(buf, country, n); buf[n] = '\0';
        safe_copy(out_loc->country, sizeof(out_loc->country), buf);
    }

    double lat = 0.0, lon = 0.0;
    bool has_lat = get_double(&res.entry, &lat, "location", "latitude");
    bool has_lon = get_double(&res.entry, &lon, "location", "longitude");
    if (has_lat && has_lon) {
        out_loc->latitude = lat;
        out_loc->longitude = lon;
        out_loc->has_location = true;
    }

    if (out_loc->city[0] || out_loc->country[0] || out_loc->has_location) {
        out_loc->has_location = true;
        return true;
    }
    return false;
}
