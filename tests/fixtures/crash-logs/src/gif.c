struct codec { int (*decode)(const int *, int); };
__attribute__((noinline)) static int decode(const int *p, int n) { return p[n + 1] * 3 + 1; }
const struct codec gif = {decode};
