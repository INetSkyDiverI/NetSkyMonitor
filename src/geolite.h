#ifndef NSM_GEOLITE_H
#define NSM_GEOLITE_H

#include <stdbool.h>
#include "nsm.h"

typedef struct {
    bool enabled;
    char db_path[512];
    void *mmdb; // MMDB_s*
} geolite_t;

bool geolite_init(geolite_t *g, const char *program_path);
void geolite_close(geolite_t *g);
bool geolite_lookup(geolite_t *g, const char *ip, location_info_t *out_loc);

#endif
