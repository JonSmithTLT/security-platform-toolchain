#include "squeeze.h"

#include <string.h>
#include <zlib.h>

#include "unity.h"

void setUp(void) {}
void tearDown(void) {}

void test_header_and_library_are_the_same_release(void) {
    TEST_ASSERT_EQUAL_STRING(ZLIB_VERSION, squeeze_zlib_version());
}

void test_round_trip(void) {
    uint8_t data[1000], packed[1000], result[1000];
    memset(data, 42, sizeof data);
    const size_t size = squeeze(data, sizeof data, packed, sizeof packed);
    TEST_ASSERT_GREATER_THAN_size_t(0, size);
    TEST_ASSERT_LESS_THAN_size_t(50, size);
    TEST_ASSERT_EQUAL_size_t(sizeof result, unsqueeze(packed, size, result, sizeof result));
    TEST_ASSERT_EQUAL_MEMORY(data, result, sizeof data);
}

void test_damaged_data_is_rejected(void) {
    const uint8_t damaged[] = "not zlib data";
    uint8_t result[100];
    TEST_ASSERT_EQUAL_size_t(0, unsqueeze(damaged, sizeof damaged, result, sizeof result));
}
