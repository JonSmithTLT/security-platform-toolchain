#ifndef LINK_H
#define LINK_H

/* Counter names. The dump prints each one under its own name. */
#define LINK_COUNTERS(X) \
    X(frames_in)         \
    X(drops)             \
    X(sent)              \
    X(errors)

#define LINK_FIELD(name) unsigned name;

struct link_err {
    unsigned tag;
    unsigned size;
};

struct link_stats {
    LINK_COUNTERS(LINK_FIELD)
    struct link_err err;
#ifdef FX_TRACE
    unsigned traced;
#else
    unsigned untraced;
#endif
};

struct link_state {
    int up;
    struct link_stats stats;
};

extern struct link_state g_link;

/* A stray macro increment, used once outside this module. */
#define LINK_DROP() (g_link.stats.drops++)

void link_init(void);
int link_rx(unsigned tag, unsigned size);
void link_on_ping(int arg);

#endif
