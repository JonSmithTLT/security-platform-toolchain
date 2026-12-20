#pragma once
#include <cstddef>
#include <string>

namespace measure {
unsigned total(const unsigned char *data, std::size_t size);
std::string compiler();  // The GCC version that built this library.
}
