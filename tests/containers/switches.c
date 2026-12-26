/* Five functions that are only reached through a table of pointers, each with a switch. In a stripped build Ghidra 12.2 ends all
   of them at the jump of the switch and reports no error. qualify-reader.sh checks that the export has them whole, against the
   sizes in the symbols of the build before it is stripped. Build it for x86-64 with gcc -O2 -fstack-protector-strong.

   by_function ends with a call through a table of functions, which looks like a switch. Built with
   -fno-asynchronous-unwind-tables -fno-unwind-tables, nothing in the program says that these are functions. The export must
   not make them a part of by_function. */
#include <stdio.h>
#include <string.h>
int g;
__attribute__((noinline)) void take(char *text, int n) { g ^= text[n & 3]; printf("%d\n", g); }
#define CASES(name) case 0: take(text, 0); break; case 1: puts(name " one"); g += 1; return 4; case 2: take(text, 2); g += 2; return 7; \
    case 3: puts(name " three"); g += 3; break; case 4: take(text, 4); g += 4; return 13; case 5: puts(name " five"); g += 5; return 16; \
    case 6: take(text, 6); g += 6; break; case 7: puts(name " seven"); g += 7; return 22;
static int by_number(char *text, int i, char *other) {
    char own[24];
    memcpy(own, text, 24); text = own;
    switch (i) { CASES("number") }
    take(own, 1);
    return g;
}
static int by_byte(char *text, int i, char *other) { switch (text[1]) { CASES("byte") } return g; }
static int in_a_loop(char *text, int i, char *other) { while (*text) { switch (*text++) { CASES("loop") } } return g; }
static int with_default(char *text, int i, char *other) {
    int k = 0;
    if (!text) return 0;
    for (int j = 0; j < i; j++) switch (text[j] & 15) { CASES("default") default: k += j; }
    return k + g;
}
static int two_in_a_row(char *text, int i, char *other) {
    if (text[0]) switch (i - 10) { CASES("first") }
    switch (other[2]) { CASES("second") }
    return 3;
}
#define FUNCTION(n) __attribute__((noinline)) static int f##n(char *text, int i, char *other) { \
    printf("function " #n " %s %d\n", text, i); g += n; puts("end " #n); return g * n; }
FUNCTION(1) FUNCTION(2) FUNCTION(3) FUNCTION(4)
static int (*const functions[4])(char *, int, char *) = { f1, f2, f3, f4 };
static int by_function(char *text, int i, char *other) {
    char own[24];
    memcpy(own, text, 24);
    take(own, 3);
    return functions[(unsigned char) own[1] & 3](text, i, other);
}
static const struct { const char *name; int (*run)(char *, int, char *); } table[] = {
    {"a", by_number}, {"b", by_byte}, {"c", in_a_loop}, {"d", with_default}, {"e", two_in_a_row}, {"f", by_function}};
int main(int c, char **v) {
    int sum = 0;
    for (int i = 0; i < 6; i++) if (!strcmp(v[0], table[i].name)) sum += table[i].run(v[0], c, v[1]);
    return sum;
}
