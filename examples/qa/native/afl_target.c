#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * Benign isolated AFL++ / replay / afl-cmin fixture for Phase 12 P7 qualification.
 *   "OK..."    -> exit 0 (distinct branch)
 *   "A..."     -> exit 0 (distinct coverage branch for afl-cmin)
 *   "B..."     -> exit 0 (distinct coverage branch for afl-cmin)
 *   "C..."     -> exit 0 (distinct coverage branch for afl-cmin)
 *   "HANG..."  -> sleep(5), exit 0 (exercises replay timeout)
 *   "CRASH..." -> abort() (SIGABRT)
 *   "Z!"       -> abort() (2-byte magic sequence discoverable by AFL++)
 */
int main(int argc, char **argv) {
    if (argc < 2) {
        return 2;
    }
    FILE *fh = fopen(argv[1], "rb");
    if (!fh) {
        return 2;
    }
    unsigned char buf[64];
    size_t n = fread(buf, 1, sizeof(buf), fh);
    fclose(fh);
    if (n == 0) {
        return 0;
    }
    if (n >= 5 && memcmp(buf, "CRASH", 5) == 0) {
        fprintf(stderr, "benign fixture crash triggered\n");
        abort();
    }
    if (n >= 4 && memcmp(buf, "HANG", 4) == 0) {
        sleep(5);
        return 0;
    }
    if (n >= 2 && buf[0] == 'Z' && buf[1] == '!') {
        fprintf(stderr, "benign fixture magic crash triggered\n");
        abort();
    }
    if (buf[0] == 'A') {
        puts("branch-a");
    } else if (buf[0] == 'B') {
        puts("branch-b");
    } else if (buf[0] == 'C') {
        puts("branch-c");
    } else if (n >= 2 && buf[0] == 'O' && buf[1] == 'K') {
        puts("ok");
    } else {
        puts("other");
    }
    return 0;
}
