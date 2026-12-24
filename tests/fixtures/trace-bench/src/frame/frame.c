/* Frame decoding. Every error is one of the FRAME_E_ codes. */
#include <string.h>

#include "frame.h"
#include "legacy.h"
#include "tb.h"

/* The frame is at least as long as its fixed part. A second check_len in crc.c checks the declared length. */
static TB_SPINE int check_len(size_t have, size_t need)
{
    if (have < need) {
        return FRAME_E_LENGTH;
    }
    return 0;
}

TB_SPINE int frame_check_magic(const uint8_t *buf)
{
    uint32_t magic;

    memcpy(&magic, buf, sizeof magic);
    if (magic != FRAME_MAGIC) {
        return FRAME_E_MAGIC;
    }
    return 0;
}

TB_SPINE int frame_decode(const uint8_t *buf, size_t len, struct frame *out)
{
    int rc = check_len(len, FRAME_OVERHEAD);

    if (rc != 0) {
        return rc;
    }
    rc = frame_check_magic(buf);
    if (rc != 0) {
        return rc;
    }
    out->kind = buf[4];
    out->length = buf[5];
    if (out->kind == FRAME_KIND_LEGACY) {
        /* Frames from old senders carry a byte-swapped length. */
        frame_note_hook((uint8_t *)buf, len);
        out->length = buf[5];
    }
    rc = frame_verify(buf, len);
    if (rc != 0) {
        return rc;
    }
    out->payload = buf + 6;
    memcpy(&out->crc, buf + 6 + out->length, sizeof out->crc);
    return 0;
}

TB_SPINE size_t frame_encode(uint8_t *out, size_t cap, uint8_t kind, const uint8_t *payload, uint8_t length)
{
    uint32_t magic = FRAME_MAGIC;
    uint16_t crc;

    if (cap < (size_t)length + FRAME_OVERHEAD) {
        return 0;
    }
    memcpy(out, &magic, sizeof magic);
    out[4] = kind;
    out[5] = length;
    memcpy(out + 6, payload, length);
    crc = frame_crc16(out + 4, (size_t)length + 2);
    memcpy(out + 6 + length, &crc, sizeof crc);
    return (size_t)length + FRAME_OVERHEAD;
}

const char *frame_strerror(int code)
{
    switch (code) {
    case FRAME_E_MAGIC:
        return "bad magic";
    case FRAME_E_LENGTH:
        return "bad length";
    case FRAME_E_CRC:
        return "bad checksum";
    default:
        return "unknown frame error";
    }
}
