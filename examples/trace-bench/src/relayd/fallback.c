/* A fallback route kept for older configurations. */
#include "relayd.h"
#include "tb.h"

int route_fallback(struct relay_ctx *ctx)
{
    ctx->last_code = 0;
    log_event(LOG_INFO, "%s", TB_SEED_S1);
    return 0;
}
