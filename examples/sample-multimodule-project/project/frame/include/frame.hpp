// A frame is a sample count, the samples and a checksum.
#pragma once

#include <cstdint>
#include <vector>

std::vector<std::uint8_t> encode_frame(const std::vector<std::uint16_t> &samples);
// Throws std::invalid_argument when the checksum or the size is wrong.
std::vector<std::uint16_t> decode_frame(const std::vector<std::uint8_t> &frame);
