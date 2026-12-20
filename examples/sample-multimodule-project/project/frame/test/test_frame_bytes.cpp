// The frame together with the real bytes module.
#include "frame.hpp"
#include "unity.h"

void setUp(void) {}
void tearDown(void) {}

void test_round_trip(void) {
    const std::vector<uint16_t> samples{7, 500, 65535};
    TEST_ASSERT_TRUE(decode_frame(encode_frame(samples)) == samples);
}
