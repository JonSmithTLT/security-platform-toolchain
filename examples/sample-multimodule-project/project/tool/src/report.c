#include "report.h"

#include <stdlib.h>

#include "telemetry.h"

int report(int count, char **values, FILE *out) {
    uint16_t samples[100];
    uint8_t packed[1000];
    if (count < 1 || count > 100) return 2;
    for (int i = 0; i < count; i++) samples[i] = (uint16_t)atoi(values[i]);
    const size_t size = telemetry_pack(samples, (size_t)count, packed, sizeof packed);
    if (size == 0) return 1;
    fprintf(out, "%d samples in %zu bytes, zlib %s\n", count, size, telemetry_zlib_version());
    return 0;
}
