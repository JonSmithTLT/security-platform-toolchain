/* Reads one badge record: a magic number, a door, a length and the owner's name. */
#include "badge.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct badge_stats g_badge_stats;

static uint32_t read_magic(const uint8_t *data) {
    return (uint32_t)data[0] << 24 | (uint32_t)data[1] << 16 | (uint32_t)data[2] << 8 | data[3];
}

/* The planted bug: the length comes from the record, and the room for the name does not. */
__attribute__((noinline)) static void copy_owner(char *owner, const uint8_t *name, size_t length) {
    for (size_t at = 0; at < length; at++) {
        owner[at] = (char)name[at];
    }
}

int badge_read(const uint8_t *data, size_t size, struct badge *badge) {
    if (size < 7 || read_magic(data) != BADGE_MAGIC) {
        g_badge_stats.rejected++;
        fputs("badge record refused\n", stderr);
        return -1;
    }
    size_t length = data[6];
    if (length > size - 7) {
        length = size - 7;
    }
    badge->magic = BADGE_MAGIC;
    badge->door = (uint16_t)(data[4] << 8 | data[5]);
    badge->owner = calloc(1, 16);
    if (badge->owner == NULL) {
        return -1;
    }
    copy_owner(badge->owner, data + 7, length);
    g_badge_stats.accepted++;
    return 0;
}
