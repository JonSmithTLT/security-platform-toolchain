#include "bytes.h"
#include "unity.h"

void setUp(void) {}
void tearDown(void) {}

void test_put_and_get_are_little_endian(void) {
    uint8_t buffer[2];
    bytes_put_u16(buffer, 0xabcd);
    TEST_ASSERT_EQUAL_HEX8(0xcd, buffer[0]);
    TEST_ASSERT_EQUAL_HEX8(0xab, buffer[1]);
    TEST_ASSERT_EQUAL_HEX16(0xabcd, bytes_get_u16(buffer));
}

void test_checksum_wraps(void) {
    const uint8_t data[] = {200, 100, 1};
    TEST_ASSERT_EQUAL_UINT8(45, bytes_checksum(data, sizeof data));
}
