#ifndef POOL_H
#define POOL_H

struct pool_stats {
    unsigned allocs;
    unsigned fails;
    unsigned used;
};

struct pool_slot {
    unsigned size;
    struct pool_stats *stats;
};

struct pool_state {
    struct pool_slot slot;
    struct pool_stats stats;
};

extern struct pool_state g_pool;

int pool_alloc(unsigned size);

#endif
