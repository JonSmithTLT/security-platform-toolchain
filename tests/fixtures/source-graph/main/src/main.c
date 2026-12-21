#include "fx.h"
#include "link.h"
#include "store.h"
#include "conf.h"
#include "pool.h"
#include "tally.h"

void fx_dump(void);

struct handler {
    int op;
    void (*fn)(int arg);
};

/* Handlers are reached only through this table. */
static const struct handler handlers[] = {
    { 1, link_on_ping },
    { 2, store_flush },
    { 3, conf_reload },
};

static void fx_dispatch(int op, int arg)
{
    unsigned i;

    for (i = 0; i < sizeof handlers / sizeof handlers[0]; i++)
        if (handlers[i].op == op)
            handlers[i].fn(arg);
}

int main(void)
{
    link_init();
    conf_get()->stats.reloads++;
    conf_set_size(9000);
    if (link_rx(0x7e, 64) < 0)
        TALLY_MISS();
    store_read(7);
    pool_alloc(16);
    tally_note(2);
    fx_dispatch(1, 5);
    fx_dispatch(2, 1);
    fx_dispatch(3, 0);
    fx_dump();
    return 0;
}
