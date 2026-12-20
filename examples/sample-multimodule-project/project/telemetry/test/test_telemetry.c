/* The library's own code. The squeeze module is mocked. */
#include "mock_squeeze.h"
#include "telemetry.h"
#include "unity.h"

void setUp(void) {}
void tearDown(void) {}

void test_pack_returns_the_compressed_size(void) {
    const uint16_t sample = 1;
    uint8_t out[10];
    squeeze_ExpectAnyArgsAndReturn(9);
    TEST_ASSERT_EQUAL_size_t(9, telemetry_pack(&sample, 1, out, sizeof out));
}

void test_unpack_fails_when_decompression_fails(void) {
    const uint8_t packed[1] = {0};
    uint16_t out[10];
    unsqueeze_ExpectAnyArgsAndReturn(0);
    TEST_ASSERT_EQUAL_size_t(0, telemetry_unpack(packed, sizeof packed, out, 10));
}
