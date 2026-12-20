/* The shared library through its public API. Leaves debug files. */
#include <stdio.h>
#include <string.h>

#include "telemetry.h"
#include "unity.h"

static uint16_t samples[1000];
static uint8_t packed[2048];

void setUp(void) {
    for (size_t i = 0; i < 1000; i++) samples[i] = (uint16_t)(i / 100);
    memset(packed, 0, sizeof packed);
}
void tearDown(void) {}

static void save(const char *path, const void *data, size_t size) {
    FILE *file = fopen(path, "wb");
    TEST_ASSERT_NOT_NULL(file);
    const size_t written = fwrite(data, 1, size, file);
    TEST_ASSERT_EQUAL_INT(0, fclose(file));
    TEST_ASSERT_EQUAL_size_t(size, written);
}

void test_uses_the_static_zlib(void) {
    TEST_ASSERT_EQUAL_STRING("1.4", telemetry_zlib_version());
}

void test_round_trip(void) {
    uint16_t result[1000];
    const size_t size = telemetry_pack(samples, 1000, packed, sizeof packed);
    save(TEST_DEBUG_DIR "/telemetry_samples.bin", samples, sizeof samples);
    save(TEST_DEBUG_DIR "/telemetry_packed.bin", packed, size);
    TEST_ASSERT_GREATER_THAN_size_t(0, size);
    TEST_ASSERT_LESS_THAN_size_t(200, size);
    TEST_ASSERT_EQUAL_size_t(1000, telemetry_unpack(packed, size, result, 1000));
    TEST_ASSERT_EQUAL_UINT16_ARRAY(samples, result, 1000);
}

void test_too_little_room_is_rejected(void) {
    uint16_t result[10];
    const size_t size = telemetry_pack(samples, 1000, packed, sizeof packed);
    TEST_ASSERT_EQUAL_size_t(0, telemetry_unpack(packed, size, result, 10));
}
