#include "report.h"

int main(int argc, char **argv) {
    return report(argc - 1, argv + 1, stdout);
}
