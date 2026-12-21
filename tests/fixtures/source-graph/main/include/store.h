#ifndef STORE_H
#define STORE_H

struct store_stats {
    unsigned reads;
    unsigned errors;
    unsigned retries;
    unsigned flushes;
    struct {
        unsigned total;
        unsigned peak;
    } bytes;
};

struct store_state {
    unsigned blocks;
    struct store_stats stats;
};

extern struct store_state g_store;

int store_read(unsigned block);
void store_flush(int arg);
int store_selftest(void);

#endif
