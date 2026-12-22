/* Two files with a static function of one name, called through a table. */
#include <stdlib.h>
struct codec { int (*decode)(const int *, int); };
extern const struct codec wav, gif;
static volatile int sink;
__attribute__((noinline)) static int decode_with(const struct codec *codec) { int r = codec->decode(malloc(8), 2); sink = r; return r + 1; }
int play(int which) { return decode_with(which ? &gif : &wav) + 1; }
