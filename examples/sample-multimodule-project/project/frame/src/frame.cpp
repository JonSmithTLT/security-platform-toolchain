#include "frame.hpp"

#include <stdexcept>

#include "bytes.h"

std::vector<std::uint8_t> encode_frame(const std::vector<std::uint16_t> &samples) {
    if (samples.size() > UINT16_MAX) throw std::invalid_argument("too many samples");
    std::vector<std::uint8_t> frame(2 + 2 * samples.size());
    bytes_put_u16(frame.data(), static_cast<std::uint16_t>(samples.size()));
    for (std::size_t i = 0; i < samples.size(); i++)
        bytes_put_u16(&frame[2 + 2 * i], samples[i]);
    frame.push_back(bytes_checksum(frame.data(), frame.size()));
    return frame;
}

std::vector<std::uint16_t> decode_frame(const std::vector<std::uint8_t> &frame) {
    if (frame.size() < 3 || bytes_checksum(frame.data(), frame.size() - 1) != frame.back())
        throw std::invalid_argument("wrong checksum");
    std::vector<std::uint16_t> samples(bytes_get_u16(frame.data()));
    if (frame.size() != 3 + 2 * samples.size()) throw std::invalid_argument("wrong size");
    for (std::size_t i = 0; i < samples.size(); i++)
        samples[i] = bytes_get_u16(&frame[2 + 2 * i]);
    return samples;
}
