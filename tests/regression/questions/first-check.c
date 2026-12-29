/* A program that rejects every input at its first check: 16 bytes would have to give the right sum.
   With -DBEHIND=1 it has 256 branches behind the check. No fuzzer gets there, so it reaches almost none of its code. */
#include <stdint.h>
#include <stdio.h>

static uint64_t mix(const uint8_t *in) {
    uint64_t sum = 0x9ae16a3b2f90404fu;
    for (int i = 0; i < 16; i++) sum = (sum ^ in[i]) * 0x100000001b3u, sum ^= sum >> 29;
    return sum;
}

int main(int argc, char **argv) {
    uint8_t in[256] = {0};
    FILE *file = argc > 1 ? fopen(argv[1], "rb") : NULL;
    if (!file) return 1;
    size_t size = fread(in, 1, sizeof in, file);
    fclose(file);
    if (size < 24 || mix(in) != 0x0123456789abcdefu) return 0;
#if BEHIND
    volatile unsigned state = 0;
#define ONE(n) if (in[16 + n % 8] == n) state += state ^ n;
#define FOUR(n) ONE(n) ONE(n + 1) ONE(n + 2) ONE(n + 3)
#define MANY(n) FOUR(n) FOUR(n + 4) FOUR(n + 8) FOUR(n + 12) FOUR(n + 16) FOUR(n + 20) FOUR(n + 24) FOUR(n + 28)
    MANY(0) MANY(32) MANY(64) MANY(96) MANY(128) MANY(160) MANY(192) MANY(224)
#endif
    return 0;
}
