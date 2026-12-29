#ifndef HARBOUR_BRINE_H
#define HARBOUR_BRINE_H
#include <stddef.h>
#include <stdint.h>

uint32_t brine_checksum(const uint8_t *data, size_t size);
#endif
