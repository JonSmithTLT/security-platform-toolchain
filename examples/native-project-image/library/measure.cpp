#include "measure.h"

namespace measure {
unsigned total(const unsigned char *data, std::size_t size) {
    unsigned sum = 0;
    for (std::size_t i = 0; i < size; i++)
        sum += data[i];
    return sum;
}

std::string compiler() { return __VERSION__; }
}
