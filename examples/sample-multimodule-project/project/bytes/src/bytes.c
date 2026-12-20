#include "bytes.h"

void bytes_put_u16(uint8_t *out, uint16_t value) {
    out[0] = (uint8_t)(value & 0xff);
    out[1] = (uint8_t)(value >> 8);
}

uint16_t bytes_get_u16(const uint8_t *in) {
    return (uint16_t)(in[0] | in[1] << 8);
}

uint8_t bytes_checksum(const uint8_t *data, size_t size) {
    uint8_t sum = 0;
    for (size_t i = 0; i < size; i++) sum = (uint8_t)(sum + data[i]);
    return sum;
}
