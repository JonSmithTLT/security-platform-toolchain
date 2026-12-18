#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/*
 * Benign isolated libFuzzer fixture for Phase 12 P7 qualification.
 * Triggers a deterministic ASan heap-buffer-overflow on the 3-byte magic "BUG".
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *buf = (char *)malloc(4);
    if (!buf) {
        return 0;
    }
    memset(buf, 'x', 4);
    if (size >= 3 && data[0] == 'B' && data[1] == 'U' && data[2] == 'G') {
        volatile char oob = buf[16];
        (void)oob;
    }
    free(buf);
    return 0;
}
