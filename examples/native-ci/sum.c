#if defined(EXPECT_SANITIZERS) && !defined(__SANITIZE_ADDRESS__)
#error "The C source must be instrumented in the sanitized GCC build"
#endif

int sum_gcc_major(void) {
    return __GNUC__;
}

int sum(int left, int right) {
    if (left < 0) {
        return right - left;
    }
    return left + right;
}
