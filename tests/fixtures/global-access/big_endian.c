/* Synthetic fixture for a big-endian processor. */
struct settings { unsigned char first; unsigned low : 3, high : 5, wide : 12, last : 4; short shift; unsigned number; };
struct settings settings = {1, 5, 17, 0xabc, 9, -2, 0x11223344};

void set_low(void) { settings.low = 2; }
void set_wide(int v) { settings.wide = v; }
int get_last(void) { return settings.last; }
void set_number(struct settings *s) { s->number = 4; }
int __start(void) { set_low(); set_wide(4); set_number(&settings); return get_last(); }
