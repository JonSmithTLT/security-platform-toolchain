#include "vendorsum.h"

unsigned vendor_total(const unsigned char *data, size_t size) {
    unsigned sum = 0;
    for (size_t i = 0; i < size; i++)
        sum += data[i];
    return sum;
}

const char *vendor_compiler(void) { return __VERSION__; }
