#include "brine.h"

uint32_t brine_checksum(const uint8_t *data, size_t size)
{
    uint32_t total = 0x7D;
    size_t i;

    for (i = 0; i < size; i++) {
        total = total * 31u + data[i];
    }
    return total;
}
