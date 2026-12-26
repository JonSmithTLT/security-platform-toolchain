/* Switches that Ghidra 12.2 can't follow, because GCC reads the number twice: once for the check and once for the jump.
   qualify-reader.sh exports it stripped and compares each case in the C with the number that the case hands to say(): case N
   says N + 1000, and the default says 999. Build it for x86-64 with gcc -O2.

   In nested, the second switch is only reached through the first. In shorter, the program never has the numbers 6 and 7, so the
   table has six entries and there is no check. In checked_call, a call through a table of functions follows a check, as a switch
   does, and its functions must stay functions of their own. */
#include <stdio.h>
#include <string.h>
struct kinds { int more; unsigned char of[256]; };
static int said;
__attribute__((noinline)) static void say(int n) { said = said * 31 + n; printf("%d\n", said); }
#define SAY(n) case n: say(n + 1000); break;

__attribute__((noinline)) static int plain(const struct kinds *kinds, const unsigned char *text) {
    while (*text) {
        switch (kinds->of[*text]) {
            SAY(0) SAY(1) SAY(2) SAY(4) SAY(5) SAY(7) SAY(8) SAY(9)
            case 12: case 14: say(1012); break;
            default: say(999);
        }
        text++;
    }
    return said;
}

__attribute__((noinline)) static int nested(const struct kinds *kinds, const unsigned char *text) {
    for (; *text; text++) {
        switch (kinds->of[*text]) {
            SAY(3) SAY(4) SAY(5)
            case 6:
                if (!*++text) return -1;
                switch (kinds->of[*text]) {
                    SAY(0) SAY(1) SAY(3) SAY(5) SAY(6) SAY(11)
                    default: say(999); return -2;
                }
                break;
            SAY(7) SAY(9) SAY(10)
            default: say(999);
        }
    }
    return said;
}

__attribute__((noinline)) static int shorter(const struct kinds *kinds, const unsigned char *text) {
    switch (kinds->of[*text] & 7) {
        SAY(0) SAY(1) SAY(2) SAY(3) SAY(4) SAY(5)
        default: __builtin_unreachable();
    }
    return said;
}

#define FUNCTION(n) __attribute__((noinline)) static int f##n(const struct kinds *kinds, const unsigned char *text) { \
    printf("function " #n " %d %d\n", kinds->more, text[n]); said += n; puts("end " #n); return said * n; }
FUNCTION(1) FUNCTION(2) FUNCTION(3) FUNCTION(4) FUNCTION(5)
static int (*const functions[5])(const struct kinds *, const unsigned char *) = {f1, f2, f3, f4, f5};
__attribute__((noinline)) static int checked_call(const struct kinds *kinds, const unsigned char *text) {
    if (kinds->of[*text] < 5) return functions[kinds->of[*text]](kinds, text);
    return -1;
}

static const struct { const char *name; int (*run)(const struct kinds *, const unsigned char *); } table[] = {
    {"a", plain}, {"b", nested}, {"c", shorter}, {"d", checked_call}};
int main(int count, char **words) {
    static struct kinds kinds;
    int sum = 0;
    for (int i = 0; i < 256; i++) kinds.of[i] = words[0][i % 3] % 15;
    for (int i = 0; i < 4; i++) if (!strcmp(words[0], table[i].name)) sum += table[i].run(&kinds, (const unsigned char *) words[count - 1]);
    return sum;
}
