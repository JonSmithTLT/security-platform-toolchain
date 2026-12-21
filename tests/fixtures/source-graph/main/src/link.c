#include "fx.h"
#include "link.h"
#include "tally.h"

struct link_state g_link;

static void link_count(struct link_stats *st, unsigned size)
{
    if (size > 1500) {
        st->err.size++;
        return;
    }
    st->frames_in += 1;
}

int link_rx(unsigned tag, unsigned size)
{
    if (!g_link.up) {
        g_link.stats.drops++;
        return -1;
    }
    if (size == 0)
        return -1;
    if (tag != 0x7e) {
        g_link.stats.err.tag = g_link.stats.err.tag + 1;
        g_link.stats.errors++;
        return -1;
    }
#ifdef FX_TRACE
    g_link.stats.traced++;
#else
    g_link.stats.untraced++;
#endif
    g_tally.cache.hits++;
    link_count(&g_link.stats, size);
    return 0;
}

void link_on_ping(int arg)
{
    if (arg > 0 && g_link.up)
        g_link.stats.sent += (unsigned)arg;
}

void link_init(void)
{
    /* Not an access: g_link.stats.drops++ in a comment. */
    memset(&g_link, 0, sizeof(struct link_state));
    g_link.up = 1;
}
