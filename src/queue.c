#include "queue.h"

#include <time.h>

static void timespec_add_ms(struct timespec *ts, int ms) {
    ts->tv_sec += ms / 1000;
    ts->tv_nsec += (ms % 1000) * 1000000L;
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
}

void eq_init(event_queue_t *q) {
    q->head = q->tail = q->count = 0;
    pthread_mutex_init(&q->mu, NULL);
    pthread_cond_init(&q->cv, NULL);
}

void eq_destroy(event_queue_t *q) {
    pthread_mutex_destroy(&q->mu);
    pthread_cond_destroy(&q->cv);
}

bool eq_push(event_queue_t *q, const scan_event_t *ev) {
    bool ok = false;
    pthread_mutex_lock(&q->mu);
    if (q->count < NSM_QUEUE_CAP) {
        q->items[q->tail] = *ev;
        q->tail = (q->tail + 1) % NSM_QUEUE_CAP;
        q->count++;
        ok = true;
        pthread_cond_signal(&q->cv);
    }
    pthread_mutex_unlock(&q->mu);
    return ok;
}

bool eq_pop(event_queue_t *q, scan_event_t *out_ev, int timeout_ms) {
    bool ok = false;
    pthread_mutex_lock(&q->mu);
    if (q->count == 0 && timeout_ms != 0) {
        if (timeout_ms < 0) {
            while (q->count == 0) pthread_cond_wait(&q->cv, &q->mu);
        } else {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            timespec_add_ms(&ts, timeout_ms);
            while (q->count == 0) {
                int rc = pthread_cond_timedwait(&q->cv, &q->mu, &ts);
                if (rc != 0) break;
            }
        }
    }

    if (q->count > 0) {
        *out_ev = q->items[q->head];
        q->head = (q->head + 1) % NSM_QUEUE_CAP;
        q->count--;
        ok = true;
    }
    pthread_mutex_unlock(&q->mu);
    return ok;
}
