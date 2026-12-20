#include <fstream>
#include <iostream>
#include <string>

extern "C" int sum(int, int);

static bool expected_runtime() {
    // The target uses the shared GCC sanitizer runtimes on Linux.
    std::ifstream maps("/proc/self/maps");
    if (!maps) return false;
    bool asan = false, ubsan = false;
    for (std::string line; std::getline(maps, line);) {
        asan |= line.find("/libasan.so") != std::string::npos;
        ubsan |= line.find("/libubsan.so") != std::string::npos;
    }
    std::cout << "ASan=" << asan << " UBSan=" << ubsan << '\n';
#ifdef EXPECT_SANITIZERS
    return asan && ubsan;
#else
    return !asan && !ubsan;
#endif
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    const std::string expected = argv[1];
    if (expected == "runtime") return expected_runtime() ? 0 : 1;
    const int actual = sum(3, 4);
    std::cout << "Expected " << expected << ", got " << actual << '\n';
    return std::to_string(actual) == expected ? 0 : 1;
}
