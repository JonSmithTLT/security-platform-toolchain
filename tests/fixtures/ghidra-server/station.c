#include <stdio.h>

#include "sensor.h"

struct station_config g_station = {0x57a71011, {"indoor", 4, 2}, {"outdoor", 9, 5}, 300};

__attribute__((noinline)) static void report_failure(const struct sensor_config *config, int code) {
    fprintf(stderr, "station: %s sensor gave no reading (code %d)\n", config->name, code);
}

__attribute__((noinline)) static int poll_sensor(const struct sensor_config *config) {
    int celsius = 0;
    int code = sensor_read(config, &celsius);
    if (code != 0) {
        report_failure(config, code);
        return code;
    }
    printf("%s: %d C\n", config->name, celsius);
    return 0;
}

int main(void) {
    if (g_station.magic != 0x57a71011) {
        return 2;
    }
    return poll_sensor(&g_station.indoor) | poll_sensor(&g_station.outdoor);
}
