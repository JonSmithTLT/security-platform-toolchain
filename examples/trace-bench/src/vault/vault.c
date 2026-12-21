/* The record store. Each record keeps a CRC computed by libframe. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "frame.h"
#include "metrics.h"
#include "tb.h"
#include "vault.h"

void vault_log(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    fputs("[vault] ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

struct vault *vault_open(const char *name, unsigned capacity)
{
    struct vault *v = calloc(1, sizeof *v);

    if (v == NULL) {
        return NULL;
    }
    v->slots = calloc(capacity, sizeof *v->slots);
    if (v->slots == NULL) {
        free(v);
        return NULL;
    }
    snprintf(v->name, sizeof v->name, "%s", name);
    v->capacity = capacity;
    vault_log("opened store %s with %u slots", v->name, capacity);
    return v;
}

void vault_close(struct vault *v)
{
    if (v != NULL) {
        free(v->slots);
        free(v);
    }
}

/* Returns a free slot, compacting the store when every slot has been handed out. */
static TB_SPINE int vault_reserve(struct vault *v)
{
    if (v->count == v->capacity) {
        if (vault_compact(v) != 0 || v->count == v->capacity) {
            return -1;
        }
    }
    return (int)v->count++;
}

TB_SPINE int vault_put(struct vault *v, const char *key, const uint8_t *value, size_t len)
{
    struct slot *s;
    size_t key_len;
    int idx;

    if (key == NULL || len > VAULT_VALUE_SIZE) {
        vault_log("invalid record: %s", key ? key : "(none)");
        return VAULT_E_KEY;
    }
    key_len = strlen(key);
    if (key_len > VAULT_KEY_SIZE) {
        vault_log("invalid record: %s", key);
        return VAULT_E_KEY;
    }
    idx = vault_reserve(v);
    if (idx < 0) {
        vault_log("store %s is full (code %d)", v->name, VAULT_E_FULL);
        metrics_count("vault.full");
        return VAULT_E_FULL;
    }
    s = &v->slots[idx];
    s->magic = VAULT_SLOT_MAGIC;
    memcpy(s->key, key, key_len + 1);
    memcpy(s->value, value, len);
    s->len = len;
    s->used = 1;
    s->crc = frame_crc16(value, len);
    metrics_count("vault.put");
    return 0;
}

TB_SPINE int vault_commit(struct vault *v)
{
    for (unsigned i = 0; i < v->count; i++) {
        struct slot *s = &v->slots[i];

        if (s->used && frame_crc16(s->value, s->len) != s->crc) {
            vault_log("commit failed for %s (code %d)", s->key, VAULT_E_COMMIT);
            return VAULT_E_COMMIT;
        }
    }
    v->generation++;
    vault_log("commit generation %u (%u records)", v->generation, v->count);
    metrics_count("vault.commit");
    return 0;
}
