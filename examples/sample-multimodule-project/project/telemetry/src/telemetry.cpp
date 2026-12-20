#include "telemetry.h"

#include <algorithm>
#include <exception>
#include <vector>

#include "frame.hpp"
#include "squeeze.h"

size_t telemetry_pack(const uint16_t *samples, size_t count, uint8_t *out, size_t capacity) try {
    const auto frame = encode_frame({samples, samples + count});
    return squeeze(frame.data(), frame.size(), out, capacity);
} catch (const std::exception &) {
    return 0;
}

size_t telemetry_unpack(const uint8_t *packed, size_t size, uint16_t *out, size_t capacity) try {
    std::vector<uint8_t> frame(3 + 2 * capacity);
    frame.resize(unsqueeze(packed, size, frame.data(), frame.size()));
    const auto samples = decode_frame(frame);
    std::copy(samples.begin(), samples.end(), out);
    return samples.size();
} catch (const std::exception &) {
    return 0;
}

const char *telemetry_zlib_version(void) {
    return squeeze_zlib_version();
}
