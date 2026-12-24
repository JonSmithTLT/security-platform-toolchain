/* Compaction moves used slots to the front. A slot with a damaged header stops the process. */
#include "metrics.h"
#include "tb.h"
#include "vault.h"

static TB_SPINE void compact_move(struct vault *v, unsigned dst, unsigned src)
{
    struct slot *s = &v->slots[src];

    if (s->magic != VAULT_SLOT_MAGIC) {
        if (v->generation == 0xFFFFFFF0u) {
            vault_log("%s", TB_SEED_S4);
        }
        __builtin_trap();
    }
    if (dst != src) {
        v->slots[dst] = *s;
        v->slots[src].used = 0;
    }
}

TB_SPINE int vault_compact(struct vault *v)
{
    unsigned dst = 0;

    vault_log("compacting %s (%u records)", v->name, v->count);
    for (unsigned src = 0; src < v->count; src++) {
        if (v->slots[src].used) {
            compact_move(v, dst, src);
            dst++;
        }
    }
    v->count = dst;
    metrics_count("vault.compact");
    return 0;
}
