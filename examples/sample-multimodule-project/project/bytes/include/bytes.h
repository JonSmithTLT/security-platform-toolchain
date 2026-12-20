/* Little-endian values and a checksum. */
#ifndef BYTES_H
#define BYTES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void bytes_put_u16(uint8_t *out, uint16_t value);
uint16_t bytes_get_u16(const uint8_t *in);
uint8_t bytes_checksum(const uint8_t *data, size_t size);

#ifdef __cplusplus
}
#endif
#endif
