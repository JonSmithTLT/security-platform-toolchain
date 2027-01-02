// Prints what the compiler made of each string.
#include <stdio.h>
#include <uchar.h>
#include <wchar.h>
#define END 0x1e
static void say(const char *text) { fputs(text, stdout); putchar(END); }
// Also what stands after a zero
#define say_all(text) (fwrite(text, 1, sizeof(text) - 1, stdout), putchar(END))
#define SAY(name, type) static void name(const type *text) { while (*text) putchar((int)*text++); putchar(END); }
SAY(say_wide, wchar_t)
SAY(say_16, char16_t)
SAY(say_32, char32_t)
