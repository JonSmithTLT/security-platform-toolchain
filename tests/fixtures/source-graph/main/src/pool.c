#include "pool.h"
#include "link.h"

struct pool_state g_pool = { { 64, &g_pool.stats }, { 0, 0, 0 } };
static struct pool_stats *g_pool_sp = &g_pool.stats;

static void pool_used(struct pool_slot *slot, int up)
{
    switch (up) {
    case 1:
        slot->stats->used++;
        break;
    default:
        slot->stats->used--;
        break;
    }
}

int pool_alloc(unsigned size)
{
    if (size > g_pool.slot.size) {
        LINK_DROP();
        g_pool_sp->fails++;
        return -1;
    }
    g_pool_sp->allocs += 1;
    pool_used(&g_pool.slot, 1);
    return 0;
}
