/* Ends a program that asks for more memory at once than a limit, so that every machine reports it in the same way.
 *
 * Without this, AddressSanitizer passes a huge request on to the system. One machine refuses it, and the program crashes.
 * Another one grants it, and the same input looks like a hang or like a good one.
 *
 * qa-native preloads this library into targets with AddressSanitizer and sets SPT_MAX_ALLOCATION_BYTES. crash_report.py
 * reads the line it prints.
 *
 * A program of GCC takes AddressSanitizer from a library. The functions below come before that library, so they see a
 * request before any memory is taken. A program of clang holds AddressSanitizer itself, so they are never called there.
 * Then AddressSanitizer calls after_malloc(), when it has the memory. This library does nothing without a limit.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static size_t limit = SIZE_MAX;

static void check(size_t size) {
    void (*print_stack)(void);
    char line[160];
    int length;

    if (size <= limit) {
        return;
    }
    length = snprintf(line, sizeof line, "==%ld==SPT: huge allocation of %zu bytes, the limit is %zu bytes\n",
                      (long)getpid(), size, limit);
    *(void **)&print_stack = dlsym(RTLD_DEFAULT, "__sanitizer_print_stack_trace");
    if (write(STDERR_FILENO, line, (size_t)length) == length && print_stack != NULL) {
        print_stack();
    }
    abort();
}

/* The next function of a name. The constructor finds them all, but some calls come before it. dlsym() itself can call
 * calloc(), and copes with NULL from it. There are no other threads yet, and AddressSanitizer is not ready for
 * thread-local variables. */
static void find(void **real, const char *name) {
    static int searching;

    if (*real == NULL && !searching) {
        searching = 1;
        *real = dlsym(RTLD_NEXT, name);
        searching = 0;
    }
}

#define FORWARD(name, parameters, arguments, size) \
    static void *(*real_##name) parameters;        \
    void *name parameters {                        \
        find((void **)&real_##name, #name);        \
        if (real_##name == NULL) {                 \
            return NULL;                           \
        }                                          \
        check(size);                               \
        return real_##name arguments;              \
    }

/* A product over the largest size_t is the business of the function itself, which refuses it. */
static size_t product(size_t count, size_t size) {
    size_t bytes;
    return __builtin_mul_overflow(count, size, &bytes) ? 0 : bytes;
}

FORWARD(malloc, (size_t size), (size), size)
FORWARD(calloc, (size_t count, size_t size), (count, size), product(count, size))
FORWARD(realloc, (void *memory, size_t size), (memory, size), size)
/* operator new and operator new[] of C++. */
void *_Znwm(size_t size);
void *_Znam(size_t size);
FORWARD(_Znwm, (size_t size), (size), size)
FORWARD(_Znam, (size_t size), (size), size)

static void after_malloc(const volatile void *address, size_t size) {
    (void)address;
    check(size);
}

static void after_free(const volatile void *address) {
    (void)address;
}

__attribute__((constructor)) static void start(void) {
    const char *text = getenv("SPT_MAX_ALLOCATION_BYTES");
    int (*install)(void (*)(const volatile void *, size_t), void (*)(const volatile void *));
    unsigned long long bytes;
    char *end;

    find((void **)&real_malloc, "malloc");
    find((void **)&real_calloc, "calloc");
    find((void **)&real_realloc, "realloc");
    find((void **)&real__Znwm, "_Znwm");
    find((void **)&real__Znam, "_Znam");
    /* A program that the target starts, such as the symbolizer of AddressSanitizer, gets this library too. */
    if (text == NULL || *text == '\0' || dlsym(RTLD_DEFAULT, "__asan_init") == NULL) {
        return;
    }
    errno = 0;
    bytes = strtoull(text, &end, 10);
    if (errno != 0 || *end != '\0' || bytes == 0) {
        return;
    }
    limit = bytes;
    *(void **)&install = dlsym(RTLD_DEFAULT, "__sanitizer_install_malloc_and_free_hooks");
    if (install != NULL) {
        install(after_malloc, after_free);
    }
}
