/* A fuzz target with one integer overflow, built with -fno-sanitize-recover=undefined so that UBSan stops it. */
#include <stddef.h>
#include <stdint.h>

static volatile int sink;
__attribute__((noinline)) void total(int a) { sink = a + 2147483647; }
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 0 && data[0] == 'A') total((int)size);
  return 0;
}
#ifdef WITH_MAIN
int main(void) { return LLVMFuzzerTestOneInput((const uint8_t *)"AA", 2); }
#endif
