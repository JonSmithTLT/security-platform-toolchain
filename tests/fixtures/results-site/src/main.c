#include "parcel.h"

#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    uint8_t data[1024];
    struct parcel parcel = {0};
    FILE *file = argc > 1 ? fopen(argv[1], "rb") : NULL;
    if (file == NULL) {
        fputs("usage: parcel FILE\n", stderr);
        return 2;
    }
    size_t size = fread(data, 1, sizeof(data), file);
    fclose(file);
    int result = parcel_read(data, size, &parcel);
    if (result == 0) {
        printf("%u g to zone %u for %s\n", parcel.grams, parcel.zone, parcel.receiver ? parcel.receiver : "nobody");
    }
    free(parcel.sender);
    free(parcel.receiver);
    free(parcel.photo);
    return result == 0 ? 0 : 1;
}
