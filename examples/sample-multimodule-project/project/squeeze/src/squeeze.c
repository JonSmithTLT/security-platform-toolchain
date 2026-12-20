#include "squeeze.h"

#include <zlib.h>

size_t squeeze(const uint8_t *data, size_t size, uint8_t *out, size_t capacity) {
    uLongf written = capacity;
    return compress2(out, &written, data, size, Z_BEST_COMPRESSION) == Z_OK ? written : 0;
}

size_t unsqueeze(const uint8_t *data, size_t size, uint8_t *out, size_t capacity) {
    uLongf written = capacity;
    return uncompress(out, &written, data, size) == Z_OK ? written : 0;
}

const char *squeeze_zlib_version(void) {
    return zlibVersion();
}
