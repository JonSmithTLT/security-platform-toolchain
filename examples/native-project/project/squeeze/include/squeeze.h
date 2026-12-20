/* Compression through the third-party zlib. */
#ifndef SQUEEZE_H
#define SQUEEZE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Both return the number of bytes written to out, or 0 on failure. */
size_t squeeze(const uint8_t *data, size_t size, uint8_t *out, size_t capacity);
size_t unsqueeze(const uint8_t *data, size_t size, uint8_t *out, size_t capacity);

const char *squeeze_zlib_version(void);

#ifdef __cplusplus
}
#endif
#endif
