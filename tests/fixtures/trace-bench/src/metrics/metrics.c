/* Counters printed at exit. This library stays outside the case: a trace only needs to know a call happens. */
#include <stdio.h>
#include <string.h>

#include "metrics.h"

#define METRICS_MAX 16

static struct {
    const char *name;
    unsigned value;
} counters[METRICS_MAX];
static const char *owner = "unknown";

void metrics_init(const char *program)
{
    owner = program;
    memset(counters, 0, sizeof counters);
}

void metrics_count(const char *name)
{
    for (int i = 0; i < METRICS_MAX; i++) {
        if (counters[i].name == NULL) {
            counters[i].name = name;
        }
        if (strcmp(counters[i].name, name) == 0) {
            counters[i].value++;
            return;
        }
    }
}

void metrics_flush(void)
{
    for (int i = 0; i < METRICS_MAX && counters[i].name != NULL; i++) {
        fprintf(stderr, "metrics: %s %s=%u\n", owner, counters[i].name, counters[i].value);
    }
}
