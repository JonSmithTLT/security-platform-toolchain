/* Every form of a string in C. This "comment" has none. */
#include <stddef.h>
#include "say.h"

#define TITLE "from a macro"
#define GREET(name) say("in a macro, " "joined")
#define LONG(name) \
    do { \
        say("on the third line of a macro"); \
    } while (0)
#define NAME_OF(word) #word

_Static_assert(sizeof(int) >= 2, "this needs a larger int");

static const char *const colours[] = {
    "red",
    "dark green",
};

int main(void)
{
    char quote = '"', other = '\'';
    say("plain");
    say("a \"quoted\" word, a\ttab and a back\\slash");
    say("first line\nsecond line\n");
    say("joined " "on one line");
    say("joined "
        "over "   /* a "comment" between */
        "three lines");
    say("goes on \
after a backslash");
    say("weight %" WEIGHT " grams");
    say("caf\u00e9, caf\xc3\xa9, caf\303\251, café");
    say("one byte \xff alone");
    say("no /* comment */ and no // comment");
    say("");
    say("  \n");
    say_wide(L"wide");
    say(u8"with a prefix");
    say_16(u"sixteen bits");
    say_32(U"thirty-two bits");
    say_all("with a\0zero");
    say("\x41" "BC");
    say(WEIGHT " stands first");
    say("last stands " WEIGHT);
    say("{}");
    say("begins "
#ifdef DEPOT
        "in the depot"
#else
        "elsewhere"
#endif
        " and ends");
#pragma message("for the compiler")
#if SIDE
    say("one side");
#else
    say("the other side");
#endif
#if 0
    say("never built");
#error "this is no string"
#endif
    say(TITLE);
    GREET(depot);
    LONG(depot);
    say(colours[0]); say(colours[1]);
    return quote == other ? 1 : 0; // "no string"
}
