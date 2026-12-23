/* Synthetic fixture for the p-code reader: a shared library, so Ghidra places it at 0x100000.
 * Every name and value is invented. noipa keeps each case in its own function at -O2. */
#include <stddef.h>
#include <stdint.h>

#define PX __attribute__((noinline, noclone, noipa, used))
#define PX_LOCAL __attribute__((visibility("hidden")))

struct px_limits { uint32_t low; uint32_t high; };

struct px_link {
    uint32_t id;
    uint32_t mode : 3;
    uint32_t depth : 13;
    uint32_t spare : 16;
    struct px_limits limits;
    uint32_t *watch;
};

struct px_box {
    uint32_t version;
    uint32_t total;
    struct px_link main_link;
    struct px_link backup;
    struct px_link links[8];
    struct px_box *next;
    char blob[0x180000];
    uint32_t tail;
};

PX_LOCAL struct px_box px_state = { .version = 3 };
PX_LOCAL uint32_t *px_watched;
struct px_box *px_shared;
struct px_limits px_defaults = { 1, 9 };

/* helpers that see only a field's address */
PX void px_add(uint32_t *value, uint32_t n) { *value += n; }
PX void px_fill(uint32_t *first, uint32_t *second, struct px_limits *third) { *first = *second + third->high; }
PX void px_take(size_t size) { px_state.total = (uint32_t)size; }

/* a field address computed from a pointer, passed to a helper, then the same pointer used again */
PX void px_tune(struct px_box *b, uint32_t n)
{
    px_add(&b->backup.limits.high, n);
    b->total = n;
}

/* the third parameter is first used after its register held something else */
PX void px_late(struct px_box *b, uint32_t *extra, struct px_link *late)
{
    px_fill(&b->total, extra, &b->main_link.limits);
    late->id = 7;
}

/* two values loaded through the same temporary */
PX void px_pair(const struct px_link *a, const struct px_link *b, struct px_limits *out)
{
    out->low = a->limits.low;
    out->high = b->limits.high;
}

PX void px_set_depth(struct px_box *b, unsigned depth) { b->backup.depth = depth; }

PX void px_copy_link(const struct px_box *b, struct px_link *out) { *out = b->backup; }

PX uint64_t px_sum(const struct px_box *b)
{
    uint64_t sum = 0;
    int i;
    for (i = 0; i < 8; i++)
        sum += b->links[i].limits.high;
    return sum;
}

PX uint32_t px_chain(const struct px_box *b)
{
    uint32_t n = 0;
    for (; b; b = b->next)
        n += b->version;
    return n;
}

PX void px_store(struct px_box *b) { b->main_link.watch = &b->links[2].id; }
PX void px_store_global(struct px_box *b) { px_watched = &b->backup.id; }
PX uint32_t *px_find(struct px_box *b) { return &b->backup.limits.low; }

/* this library's own globals */
PX void px_state_bump(void) { px_state.total++; }
PX void px_state_pass(void) { px_add(&px_state.main_link.limits.low, 2); }
PX uint32_t px_state_link(long i) { return px_state.links[i].id; }
PX uint32_t px_shared_total(void) { return px_shared->total; }
PX uint32_t px_defaults_high(void) { return px_defaults.high; }

/* an offset larger than the image base, and a plain number that equals an address in this library */
PX uint32_t px_tail(const struct px_box *b) { return b->tail; }
PX void px_reserve(void) { px_take(0x100000); }

/* one of two fields, then a write through the chosen one */
PX void px_choose(struct px_box *b, int backup)
{
    uint32_t *id = backup ? &b->backup.id : &b->main_link.id;
    px_take(4);
    *id = 5;
}

PX uint32_t px_switch(struct px_box *b, unsigned op)
{
    switch (op) {
    case 0: return b->version;
    case 1: px_add(&b->total, 1); return b->total;
    case 2: b->main_link.id = 1; return 2;
    case 3: return b->backup.limits.high;
    case 4: b->next = 0; return 4;
    case 5: return b->links[1].limits.low;
    case 6: px_take(op); return b->links[3].id;
    default: return b->tail;
    }
}
