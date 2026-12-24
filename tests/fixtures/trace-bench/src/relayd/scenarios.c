/* Built-in scenarios. run_scenario calls each one through the table, never directly. */
#include <string.h>

#include "relayd.h"
#include "tb.h"
#include "vault.h"

#define MAX_FRAMES 8
#define MAX_FRAME 80

struct batch {
    uint8_t data[MAX_FRAMES][MAX_FRAME];
    const uint8_t *frames[MAX_FRAMES];
    size_t lengths[MAX_FRAMES];
    size_t count;
};

static void batch_add(struct batch *b, uint8_t kind, const char *payload)
{
    size_t i = b->count++;

    b->lengths[i] = build_frame(b->data[i], MAX_FRAME, kind, payload);
    b->frames[i] = b->data[i];
}

static int batch_run(struct relay_ctx *ctx, struct batch *b)
{
    return ingest_batch(ctx, b->frames, b->lengths, b->count) != 0 ? 2 : 0;
}

static TB_SPINE int scenario_ingest(struct relay_ctx *ctx)
{
    struct batch b = {0};

    batch_add(&b, 1, "alpha=1");
    batch_add(&b, 1, "beta=2");
    batch_add(&b, 2, "gamma=3");
    return batch_run(ctx, &b);
}

static TB_SPINE int scenario_bad_magic(struct relay_ctx *ctx)
{
    struct batch b = {0};

    batch_add(&b, 1, "alpha=1");
    batch_add(&b, 1, "delta=4");
    b.data[1][0] ^= 0x20;
    return batch_run(ctx, &b);
}

static TB_SPINE int scenario_bad_length(struct relay_ctx *ctx)
{
    struct batch b = {0};

    batch_add(&b, 1, "epsilon=5");
    b.lengths[0] -= 1;
    batch_add(&b, 1, "zeta=6");
    b.lengths[1] = 5;
    return batch_run(ctx, &b);
}

static TB_SPINE int scenario_long_key(struct relay_ctx *ctx)
{
    struct batch b = {0};

    batch_add(&b, 3, "station-0007-humidity-offset=2");
    return batch_run(ctx, &b);
}

static TB_SPINE int scenario_compact(struct relay_ctx *ctx)
{
    struct batch b = {0};

    batch_add(&b, 1, "alpha=1");
    batch_add(&b, 3, "sensor-00042-calibration=7");
    batch_add(&b, 1, "beta=2");
    batch_add(&b, 1, "gamma=3");
    batch_add(&b, 2, "delta=4");
    batch_add(&b, 2, "epsilon=5");
    batch_add(&b, 1, "zeta=6");
    return batch_run(ctx, &b);
}

static TB_SPINE int scenario_commit(struct relay_ctx *ctx)
{
    struct batch b = {0};
    int rc;

    batch_add(&b, 1, "alpha=1");
    batch_add(&b, 2, "beta=2");
    rc = batch_run(ctx, &b);
    if (rc == 0) {
        rc = vault_commit(ctx->vault) != 0 ? 3 : 0;
    }
    return rc;
}

static const struct scenario scenarios[] = {
    {"ingest", scenario_ingest},
    {"bad-magic", scenario_bad_magic},
    {"bad-length", scenario_bad_length},
    {"long-key", scenario_long_key},
    {"compact", scenario_compact},
    {"commit", scenario_commit},
};

TB_SPINE int run_scenario(struct relay_ctx *ctx, const char *name)
{
    for (size_t i = 0; i < sizeof scenarios / sizeof scenarios[0]; i++) {
        if (strcmp(scenarios[i].name, name) == 0) {
            log_event(LOG_INFO, "relayd: running scenario %s", name);
            return scenarios[i].handler(ctx);
        }
    }
    log_event(LOG_ERROR, "relayd: unknown scenario %s", name);
    return 64;
}

/* A seed for the .comment section of relayd, which tools show next to the compiler version. */
TB_SEED_S6;
