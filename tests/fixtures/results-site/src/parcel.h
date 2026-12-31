/* The records of a parcel label, and what is counted while one is read. */
#ifndef PARCEL_H
#define PARCEL_H

#include <stddef.h>
#include <stdint.h>

#define PARCEL_MAGIC 0x50a7ce11u

struct parcel {
    char *sender;
    char *receiver;
    uint32_t grams;
    uint32_t zone;
    uint32_t cents_each;
    uint8_t *photo;
};

struct parcel_stats {
    uint32_t records;
    uint32_t refused;
};

extern struct parcel_stats g_parcel_stats;

int parcel_read(const uint8_t *data, size_t size, struct parcel *parcel);

#endif
