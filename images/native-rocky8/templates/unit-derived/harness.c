#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--fail") == 0) {
        fprintf(stderr, "spt-unit-fixture:fail\n");
        return 2;
    }
    printf("spt-unit-fixture:ok\n");
    return 0;
}
