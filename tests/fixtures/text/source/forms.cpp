// Every form of a string that C++ has and C has not.
#include <string>
#include "say.h"

extern "C" {
int parcels(void);
}

#define RAW R"(raw \n in a macro)"

static std::string operator""_s(const char *text, size_t) { return text; }

namespace depot {
template <typename T> struct Box {
    std::string label = "of a member";
    static_assert(sizeof(T) > 0, "a box holds something");
};
}

int main()
{
    const long price = 1'000'000;
    say("after a digit separator");
    say(R"(C:\depot\new "box")");
    say(R"end(has )" inside)end");
    say(R"(first line
  second line, "quoted"

fourth line)");
    say("plain and " R"(raw\t)" "\tjoined");
    say("with a suffix"_s.c_str());
    const std::string both = std::string("left ") + "right";
    say(depot::Box<int>().label.c_str());
    say_wide(LR"(wide\raw)");
    auto later = [](const char *text = "of a default") { say(text); };
    later();
    say(RAW);
    return price == 0 || both.empty();
}
