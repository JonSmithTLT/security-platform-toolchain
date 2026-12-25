/* Frames from old senders swap the nibbles of the length byte. */
#include "frame.h"
#include "legacy.h"

int frame_legacy_fixup(uint8_t *buf, size_t len)
{
    if (len < FRAME_OVERHEAD) {
        return FRAME_E_LENGTH;
    }
    buf[5] = (uint8_t)((buf[5] >> 4) | (buf[5] << 4));
    return 0;
}

TB_SPINE int frame_note_hook(uint8_t *buf, size_t len)
{
    return frame_legacy_fixup(buf, len);
}
