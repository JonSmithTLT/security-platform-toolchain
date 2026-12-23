/* Decode each frame and store its "key=value" payload. */
#include <string.h>

#include "frame.h"
#include "metrics.h"
#include "relayd.h"
#include "tb.h"
#include "vault.h"

#define REJECT_SELF_TEST 0x7FFF

TB_SPINE void report_reject(struct relay_ctx *ctx, int code)
{
    ctx->rejected++;
    ctx->last_code = code;
    if (code == REJECT_SELF_TEST) {
        log_event(LOG_INFO, "%s", TB_SEED_S2);
        return;
    }
    if (code == FRAME_E_MAGIC || code == FRAME_E_LENGTH || code == FRAME_E_CRC) {
        log_event(LOG_WARN, "relayd: record rejected (code %d): %s", code, frame_strerror(code));
    } else {
        log_event(LOG_WARN, "relayd: record rejected (code %d)", code);
    }
    metrics_count("relayd.reject");
}

static TB_SPINE int ingest_one(struct relay_ctx *ctx, const uint8_t *buf, size_t len)
{
    struct frame f;
    char key[40];
    const uint8_t *eq;
    size_t key_len;
    int rc = frame_decode(buf, len, &f);

    if (rc == FRAME_E_LENGTH) {
        log_event(LOG_WARN, "relayd: short or truncated frame (%zu bytes)", len);
    }
    if (rc != 0) {
        report_reject(ctx, rc);
        return rc;
    }
    eq = memchr(f.payload, '=', f.length);
    key_len = eq != NULL ? (size_t)(eq - f.payload) : f.length;
    if (key_len >= sizeof key) {
        key_len = sizeof key - 1;
    }
    memcpy(key, f.payload, key_len);
    key[key_len] = '\0';
    if (eq != NULL) {
        rc = vault_put(ctx->vault, key, eq + 1, f.length - key_len - 1);
    } else {
        rc = vault_put(ctx->vault, key, f.payload, 0);
    }
    if (rc != 0) {
        log_event(LOG_WARN, "invalid record: %s", key);
        report_reject(ctx, rc);
        return rc;
    }
    ctx->accepted++;
    return 0;
}

TB_SPINE int ingest_batch(struct relay_ctx *ctx, const uint8_t *const *frames, const size_t *lengths, size_t count)
{
    int failed = 0;

    for (size_t i = 0; i < count; i++) {
        if (ingest_one(ctx, frames[i], lengths[i]) != 0) {
            failed++;
        }
    }
    return failed;
}

size_t build_frame(uint8_t *out, size_t cap, uint8_t kind, const char *payload)
{
    return frame_encode(out, cap, kind, (const uint8_t *)payload, (uint8_t)strlen(payload));
}
