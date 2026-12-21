#include "store.h"

struct store_state g_store = { 128 };

static void bump(unsigned *c)
{
    (*c)++;
}

int store_read(unsigned block)
{
    struct store_stats *s = &g_store.stats;

    if (block >= g_store.blocks) {
        s->errors++;
        bump(&g_store.stats.retries);
        return -1;
    }
    s->reads = s->reads + 1;
    s->bytes.total += 512;
    return 0;
}

void store_flush(int arg)
{
    int i;

    for (i = 0; i < arg; i++)
        g_store.stats.flushes--;
}

/* A local that shadows the global: not an access to g_store. */
int store_selftest(void)
{
    struct store_state g_store = { 0 };

    g_store.stats.reads++;
    return (int)g_store.stats.reads;
}
