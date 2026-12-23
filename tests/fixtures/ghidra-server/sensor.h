/* A small weather station for the check against a real Ghidra Server. Nothing here is ever run. */
struct sensor_config {
    char name[16];
    int channel;
    int retries;
};

struct station_config {
    unsigned int magic;
    struct sensor_config indoor;
    struct sensor_config outdoor;
    int interval_seconds;
};

/* Returns 0, or 679 when the sensor sends a value outside its range. */
int sensor_read(const struct sensor_config *config, int *celsius);
