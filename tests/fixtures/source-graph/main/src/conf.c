#include "conf.h"

struct conf_state g_conf = { { 1500, 3 }, { 0, 0 } };

struct conf_state *conf_get(void)
{
    return &g_conf;
}

void conf_set_size(unsigned max_size)
{
    if (max_size < 64)
        max_size = 64;
    g_conf.limits.max_size = max_size;
    g_conf.stats.changes++;
}

void conf_reload(int arg)
{
    if (arg != 0)
        g_conf.limits.max_retry = (unsigned)arg;
    else
        g_conf.stats.changes = g_conf.stats.changes + 1;
}
