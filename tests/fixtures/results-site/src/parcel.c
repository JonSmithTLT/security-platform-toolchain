/* Reads a parcel label: a magic number, then records of a type, a length and that many bytes.
   Five bugs are planted here for tests/containers/qualify_results_site.py. Each has a comment that says "Planted". */
#include "parcel.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct route {
    uint8_t code;
    uint32_t zone;
};

struct parcel_stats g_parcel_stats;

static const struct route ROUTES[] = {{'N', 10}, {'S', 20}, {'E', 30}, {'W', 40}};

static uint32_t read_number(const uint8_t *data) {
    return (uint32_t)data[0] << 24 | (uint32_t)data[1] << 16 | (uint32_t)data[2] << 8 | data[3];
}

/* Planted 1: the room is for 16 characters, and the length comes from the label. Two callers lead here. */
static void copy_name(char *name, const uint8_t *text, size_t length) {
    for (size_t at = 0; at < length; at++) {
        name[at] = (char)text[at];
    }
}

static void read_sender(const uint8_t *text, size_t length, struct parcel *parcel) {
    parcel->sender = calloc(1, 16);
    if (parcel->sender != NULL) {
        copy_name(parcel->sender, text, length);
    }
}

static void read_receiver(const uint8_t *text, size_t length, struct parcel *parcel) {
    parcel->receiver = calloc(1, 16);
    if (parcel->receiver != NULL) {
        copy_name(parcel->receiver, text, length);
    }
}

/* Planted 2: the first byte says how many weights follow, and nobody compares it with the length. */
static void add_weights(const uint8_t *data, size_t length, struct parcel *parcel) {
    uint8_t *weights = malloc(length);
    if (weights == NULL) {
        return;
    }
    memcpy(weights, data, length);
    for (size_t at = 1; at <= weights[0]; at++) {
        parcel->grams += weights[at];
    }
    free(weights);
}

/* Planted 3: the label says how large the photo is, and the program asks for that much memory. */
static void make_photo_room(const uint8_t *data, struct parcel *parcel) {
    parcel->photo = malloc((size_t)read_number(data));
}

static const struct route *find_route(uint8_t code) {
    for (size_t at = 0; at < sizeof(ROUTES) / sizeof(ROUTES[0]); at++) {
        if (ROUTES[at].code == code) {
            return &ROUTES[at];
        }
    }
    return NULL;
}

/* Planted 4: an unknown code has no route. */
static void set_zone(const uint8_t *data, struct parcel *parcel) {
    parcel->zone = find_route(data[0])->zone;
}

/* Planted 5: a label can say that there are no items. */
static void split_price(const uint8_t *data, struct parcel *parcel) {
    parcel->cents_each = data[0] * 100u / data[1];
}

static int read_record(uint8_t type, const uint8_t *data, size_t length, struct parcel *parcel) {
    switch (type) {
    case 'S':
        read_sender(data, length, parcel);
        return 0;
    case 'R':
        read_receiver(data, length, parcel);
        return 0;
    case 'G':
        if (length > 0) {
            add_weights(data, length, parcel);
        }
        return 0;
    case 'P':
        if (length == 4) {
            make_photo_room(data, parcel);
        }
        return 0;
    case 'Z':
        if (length == 1) {
            set_zone(data, parcel);
        }
        return 0;
    case 'C':
        if (length == 2) {
            split_price(data, parcel);
        }
        return 0;
    default:
        return -1;
    }
}

int parcel_read(const uint8_t *data, size_t size, struct parcel *parcel) {
    if (size < 4 || read_number(data) != PARCEL_MAGIC) {
        g_parcel_stats.refused++;
        fputs("parcel label refused\n", stderr);
        return -1;
    }
    for (size_t at = 4; at + 2 <= size;) {
        size_t length = data[at + 1];
        if (length > size - at - 2 || read_record(data[at], data + at + 2, length, parcel) != 0) {
            g_parcel_stats.refused++;
            fputs("parcel record damaged\n", stderr);
            return -1;
        }
        g_parcel_stats.records++;
        at += 2 + length;
    }
    return 0;
}
