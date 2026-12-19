#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Benign default fixture for the unit-sanitized template. --probe-asan reads one
 * byte past a heap allocation, so a recipient can confirm AddressSanitizer is live. */
int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--fail") == 0) {
        fprintf(stderr, "spt-unit-sanitized:fail\n");
        return 2;
    }
    if (argc >= 2 && strcmp(argv[1], "--probe-asan") == 0) {
        char *buf = malloc(8);
        if (!buf) {
            return 3;
        }
        memset(buf, 'p', 8);
        volatile size_t idx = 8;
        int byte = buf[idx];
        free(buf);
        return byte == 0 ? 4 : 5;
    }
    printf("spt-unit-sanitized:ok\n");
    return 0;
}
