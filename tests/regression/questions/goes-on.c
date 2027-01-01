/* A shift that is too wide for the input "Z". The sanitizer reports it, and the program goes on. */
#include <stdio.h>

__attribute__((noinline)) static int spt_shift(int by) {
    return 1 << by;
}

__attribute__((noinline)) static int spt_read_size(FILE *file) {
    return spt_shift(fgetc(file));
}

int main(int argc, char **argv) {
    FILE *file = argc > 1 ? fopen(argv[1], "rb") : 0;
    if (!file) {
        return 2;
    }
    printf("%d\n", spt_read_size(file));
    return 0;
}
