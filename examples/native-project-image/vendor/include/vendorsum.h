#pragma once
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif
unsigned vendor_total(const unsigned char *data, size_t size);
const char *vendor_compiler(void);
#ifdef __cplusplus
}
#endif
