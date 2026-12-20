/* Public API of libtelemetry. */
#ifndef TELEMETRY_H
#define TELEMETRY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Both return the number of elements written to out, or 0 on failure. */
size_t telemetry_pack(const uint16_t *samples, size_t count, uint8_t *out, size_t capacity);
size_t telemetry_unpack(const uint8_t *packed, size_t size, uint16_t *out, size_t capacity);

/* The zlib that this library really calls. */
const char *telemetry_zlib_version(void);

#ifdef __cplusplus
}
#endif
#endif
