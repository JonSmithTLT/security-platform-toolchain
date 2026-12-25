/* libframe: decodes the relay's wire frames. */
#ifndef FRAME_H
#define FRAME_H

#include <stddef.h>
#include <stdint.h>

/* A frame: magic (4 bytes, little-endian), kind (1), payload length (1), payload, CRC-16 (2). */
#define FRAME_MAGIC 0x524C4659u
#define FRAME_OVERHEAD 8
#define FRAME_KIND_LEGACY 0xFE

#define FRAME_E_MAGIC 0x2E1
#define FRAME_E_LENGTH 0x2E2
#define FRAME_E_CRC 0x2E3

struct frame {
    uint8_t kind;
    uint8_t length;
    const uint8_t *payload;
    uint16_t crc;
};

int frame_decode(const uint8_t *buf, size_t len, struct frame *out);
int frame_check_magic(const uint8_t *buf);
int frame_verify(const uint8_t *buf, size_t len);
uint16_t frame_crc16(const uint8_t *data, size_t len);
size_t frame_encode(uint8_t *out, size_t cap, uint8_t kind, const uint8_t *payload, uint8_t length);
const char *frame_strerror(int code);
int frame_legacy_fixup(uint8_t *buf, size_t len);

#endif
