/* The tool's own code. The shared library is mocked. Leaves a debug file. */
#include "mock_telemetry.h"
#include "report.h"
#include "unity.h"

static char *values[] = {"3", "1", "4"};

void setUp(void) {}
void tearDown(void) {}

void test_reports_size_and_version(void) {
    char line[100] = "";
    telemetry_pack_ExpectAnyArgsAndReturn(12);
    telemetry_zlib_version_ExpectAndReturn("9.9");
    FILE *file = fopen(TEST_DEBUG_DIR "/report.txt", "w+");
    TEST_ASSERT_NOT_NULL(file);
    const int code = report(3, values, file);
    rewind(file);
    const char *read = fgets(line, sizeof line, file);
    fclose(file);
    TEST_ASSERT_EQUAL_INT(0, code);
    TEST_ASSERT_NOT_NULL(read);
    TEST_ASSERT_EQUAL_STRING("3 samples in 12 bytes, zlib 9.9\n", line);
}

void test_failure_gives_exit_code_1(void) {
    telemetry_pack_ExpectAnyArgsAndReturn(0);
    TEST_ASSERT_EQUAL_INT(1, report(3, values, stdout));
}
