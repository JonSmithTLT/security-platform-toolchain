#include "sensor.h"

__attribute__((noinline)) static int in_range(int celsius) {
    return celsius > -60 && celsius < 60;
}

int sensor_read(const struct sensor_config *config, int *celsius) {
    int value = config->channel * 3 - config->retries;
    if (!in_range(value)) {
        return 679;
    }
    *celsius = value;
    return 0;
}

/* These three bytes are no instruction on x86-64, so Ghidra gives only a part of the C and says so in it. */
int sensor_odd(int level) {
    if (level > 3) {
        __asm__(".byte 0x06, 0x07, 0x0e");
    }
    return level * 3;
}
