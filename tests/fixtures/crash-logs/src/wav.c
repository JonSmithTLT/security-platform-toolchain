struct codec { int (*decode)(const int *, int); };
__attribute__((noinline)) static int decode(const int *p, int n) { return p[n]; }
const struct codec wav = {decode};
