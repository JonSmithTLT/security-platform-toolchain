/* relayd: reads frames and stores their records. */
#ifndef RELAYD_H
#define RELAYD_H

#include <stddef.h>
#include <stdint.h>

struct vault;

enum log_level { LOG_INFO, LOG_WARN, LOG_ERROR };

struct relay_ctx {
    struct vault *vault;
    unsigned accepted;
    unsigned rejected;
    int last_code;
};

struct scenario {
    const char *name;
    int (*handler)(struct relay_ctx *ctx);
};

void log_event(enum log_level level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void install_crash_reporter(void);
int run_scenario(struct relay_ctx *ctx, const char *name);
int ingest_batch(struct relay_ctx *ctx, const uint8_t *const *frames, const size_t *lengths, size_t count);
void report_reject(struct relay_ctx *ctx, int code);
size_t build_frame(uint8_t *out, size_t cap, uint8_t kind, const char *payload);
int route_fallback(struct relay_ctx *ctx);

#endif
