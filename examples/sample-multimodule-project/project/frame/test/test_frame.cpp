// The frame alone. The bytes module is mocked.
#include <stdexcept>

#include "frame.hpp"
#include "mock_bytes.h"
#include "unity.h"

void setUp(void) {}
void tearDown(void) {}

void test_checksum_is_the_last_byte(void) {
    bytes_put_u16_Ignore();
    bytes_checksum_ExpectAnyArgsAndReturn(0x5a);
    const auto frame = encode_frame({1, 2});
    TEST_ASSERT_EQUAL_size_t(7, frame.size());
    TEST_ASSERT_EQUAL_HEX8(0x5a, frame.back());
}

void test_wrong_checksum_is_rejected(void) {
    bytes_checksum_ExpectAnyArgsAndReturn(1);
    bool rejected = false;
    try {
        decode_frame({0, 0, 2});
    } catch (const std::invalid_argument &) {
        rejected = true;
    }
    TEST_ASSERT_TRUE(rejected);
}
