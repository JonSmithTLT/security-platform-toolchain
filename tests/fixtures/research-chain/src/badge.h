#ifndef BADGE_H
#define BADGE_H

#include <stddef.h>
#include <stdint.h>

#define BADGE_MAGIC 0x5bad6e01u

struct badge_stats {
    uint32_t accepted;
    uint32_t rejected;
};

struct badge {
    uint32_t magic;
    uint16_t door;
    char *owner;
};

extern struct badge_stats g_badge_stats;

int badge_read(const uint8_t *data, size_t size, struct badge *badge);

#endif
