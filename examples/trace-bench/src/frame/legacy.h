/* The hook's symbol name is decoded at build time. Callers use the C name. */
#ifndef FRAME_LEGACY_H
#define FRAME_LEGACY_H

#include <stddef.h>
#include <stdint.h>

#include "tb.h"

int frame_note_hook(uint8_t *buf, size_t len) __asm__(TB_SEED_S3);

#endif
