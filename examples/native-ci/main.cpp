#include <climits>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>

extern "C" int sum(int, int);
extern "C" int sum_gcc_major(void);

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

static bool expected_compiler(const std::string &major) {
    std::cout << "C=" << sum_gcc_major() << " C++=" << __GNUC__ << '\n';
    return std::to_string(sum_gcc_major()) == major && std::to_string(__GNUC__) == major;
}

int main(int argc, char **argv) {
    if (argc == 3 && std::string(argv[1]) == "compiler") return expected_compiler(argv[2]) ? 0 : 1;
    if (argc != 2) return 2;
    const std::string expected = argv[1];
    // Deliberate errors for the sanitizer report tests.
    if (expected == "overflow") {
        std::unique_ptr<int[]> values(new int[argc]());
        return values[argc + 1];
    }
    if (expected == "signed-overflow") return sum(INT_MAX, argc) == 0;
    if (expected == "runtime") return expected_runtime() ? 0 : 1;
    const int actual = sum(3, 4);
    std::cout << "Expected " << expected << ", got " << actual << '\n';
    return std::to_string(actual) == expected ? 0 : 1;
}
