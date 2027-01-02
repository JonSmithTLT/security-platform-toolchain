/* A reader of small files with two planted bugs, for areas/runs.py. It knows their lines. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int tag(const unsigned char *data, size_t size) {
    char *name = malloc(8);
    int got = 0;
    if (name == NULL)
        return 0;
    if (size > 2 && data[0] == 'T') {
        memset(name, data[2], data[1]); /* bug one */
        got = name[0];
    }
    free(name);
    return got;
}

static int level(const unsigned char *data, size_t size) {
    int *table = calloc(4, sizeof *table), got = 0;
    if (table != NULL && size > 1 && data[0] == 'L')
        got = table[data[1]]; /* bug two */
    free(table);
    return got;
}

int main(int argc, char **argv) {
    unsigned char data[256];
    FILE *in = argc > 1 ? fopen(argv[1], "rb") : stdin;
    size_t size;
    if (in == NULL)
        return 2;
    size = fread(data, 1, sizeof data, in);
    printf("%d\n", tag(data, size) + level(data, size));
    return 0;
}
