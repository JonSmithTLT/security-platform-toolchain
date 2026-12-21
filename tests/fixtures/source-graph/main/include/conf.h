#ifndef CONF_H
#define CONF_H

struct conf_limits {
    unsigned max_size;
    unsigned max_retry;
};

struct conf_stats {
    unsigned reloads;
    unsigned changes;
};

struct conf_state {
    struct conf_limits limits;
    struct conf_stats stats;
};

extern struct conf_state g_conf;

struct conf_state *conf_get(void);
void conf_set_size(unsigned max_size);
void conf_reload(int arg);

#endif
