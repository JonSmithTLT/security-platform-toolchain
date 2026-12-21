/* Checksums. CRC-16/CCITT-FALSE over kind, length and payload. */
#include <string.h>

#include "frame.h"
#include "tb.h"

/* Same name as the static function in frame.c, different check: the declared length must match the frame. */
static TB_SPINE int check_len(size_t payload, size_t total)
{
    if (payload + FRAME_OVERHEAD != total) {
        return FRAME_E_LENGTH;
    }
    return 0;
}

TB_SPINE uint16_t frame_crc16(const uint8_t *data, size_t len)
{
    uint16_t crc = 0xFFFF;

    for (size_t i = 0; i < len; i++) {
        crc ^= (uint16_t)(data[i] << 8);
        for (int bit = 0; bit < 8; bit++) {
            crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
        }
    }
    return crc;
}

TB_SPINE int frame_verify(const uint8_t *buf, size_t len)
{
    uint16_t stored;
    int rc = check_len(buf[5], len);

    if (rc != 0) {
        return rc;
    }
    memcpy(&stored, buf + 6 + buf[5], sizeof stored);
    if (frame_crc16(buf + 4, (size_t)buf[5] + 2) != stored) {
        return FRAME_E_CRC;
    }
    return 0;
}
