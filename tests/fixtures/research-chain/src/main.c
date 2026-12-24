#include "badge.h"

#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    uint8_t data[512];
    struct badge badge;
    FILE *file = argc > 1 ? fopen(argv[1], "rb") : NULL;
    if (file == NULL) {
        fputs("usage: badge FILE\n", stderr);
        return 2;
    }
    size_t size = fread(data, 1, sizeof(data), file);
    fclose(file);
    if (badge_read(data, size, &badge) != 0) {
        return 1;
    }
    printf("door %u opens for %s\n", badge.door, badge.owner);
    free(badge.owner);
    return 0;
}
