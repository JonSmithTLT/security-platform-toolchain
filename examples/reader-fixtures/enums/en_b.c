#include "en.h"
enum mode { MODE_SLOW = 1, MODE_TURBO = 2, MODE_PANIC = 7 };
enum mode g_mode_b = MODE_PANIC;
__attribute__((noinline)) int en_mode_b(enum mode m) { return m == MODE_TURBO ? 11 : 22; }
int en_b_entry(int m) { return en_mode_b(m) + g_mode_b + g_msg.color; }
