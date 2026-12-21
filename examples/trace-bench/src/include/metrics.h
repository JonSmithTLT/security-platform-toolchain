/* libmetrics: a library outside the case. Calls into it are reported as external. */
#ifndef METRICS_H
#define METRICS_H

void metrics_init(const char *program);
void metrics_count(const char *name);
void metrics_flush(void);

#endif
