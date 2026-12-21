#include "fx.h"
#include "link.h"
#include "store.h"
#include "tally.h"

/* Each key is the counter's field name, as listed in link.h. */
#define DUMP_LINK(name) printf("\"" #name "\": %u, ", g_link.stats.name);

void fx_dump(void)
{
    printf("{\"skip\": \"g_store.stats.retries\", ");
    LINK_COUNTERS(DUMP_LINK)
    printf("\"tag\": %u, ", g_link.stats.err.tag);
    printf("\"size\": %u, ", g_link.stats.err.size);
#ifdef FX_TRACE
    printf("\"traced\": %u, ", g_link.stats.traced);
#endif
    printf("\"store_errors\": %u, ", g_store.stats.errors);
    printf("\"reads\": %u, \"flushes\": %u, ", g_store.stats.reads, g_store.stats.flushes);
    printf("\"bytes\": %u, ", g_store.stats.bytes.total);
    printf("\"hits\": %u", g_tally.cache.hits);
    printf("}\n");
}
