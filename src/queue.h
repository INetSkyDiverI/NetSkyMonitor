#ifndef NSM_QUEUE_H
#define NSM_QUEUE_H

#include <pthread.h>
#include <stdbool.h>
#include "nsm.h"

#define NSM_QUEUE_CAP 2048

typedef struct {
    scan_event_t items[NSM_QUEUE_CAP];
    int head;
    int tail;
    int count;
    pthread_mutex_t mu;
    pthread_cond_t cv;
} event_queue_t;

void eq_init(event_queue_t *q);
void eq_destroy(event_queue_t *q);
bool eq_push(event_queue_t *q, const scan_event_t *ev);
bool eq_pop(event_queue_t *q, scan_event_t *out_ev, int timeout_ms);

#endif
