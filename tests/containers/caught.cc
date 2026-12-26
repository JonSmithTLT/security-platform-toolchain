// For the reader qualification: a function with a catch, whose code Ghidra does not read, and one that only cleans up.
#include <cstdio>
#include <stdexcept>
#include <string>

__attribute__((noinline)) int check(int value) {
    if (value > 5) throw std::runtime_error("too large: " + std::to_string(value));
    return value * 3;
}

__attribute__((noinline)) int cleans(int value) {
    std::string kept(static_cast<std::size_t>(value) + 40, 'x');
    return check(value) + static_cast<int>(kept.size());
}

__attribute__((noinline)) int catches(int value) {
    try {
        return cleans(value);
    } catch (const std::exception &error) {
        std::puts(error.what());
        return -value;
    }
}

int main(int count, char **) { return catches(count); }
