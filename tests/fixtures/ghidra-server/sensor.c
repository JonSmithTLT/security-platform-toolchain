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
