#ifndef TALLY_H
#define TALLY_H

struct tally_cache {
    unsigned hits;
    unsigned misses;
};

struct tally_stats {
    unsigned calls;
    struct tally_cache cache;
};

extern struct tally_stats g_tally;

/* Defined in this submodule, used by the main repository. */
#define TALLY_MISS() do {          \
        g_tally.cache.misses++;     \
    } while (0)

void tally_note(unsigned n);

#endif
