/* Record each C or C++ compiler command of a build. commands/compile_db.py loads this library with LD_PRELOAD.
 * It replaces no function. It runs once as each program starts, and leaves every program but a compiler alone. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int ends_with(const char *name, size_t size, const char *end) {
    size_t length = strlen(end);
    return size >= length && !memcmp(name + size - length, end, length);
}

/* gcc, cc, c++, clang and ccache, also as aarch64-linux-gnu-gcc, clang++-19 or afl-gcc-fast. */
static int is_compiler(const char *path) {
    static const char *const names[] = {"cc", "gcc", "g++", "c++", "clang", "clang++", "ccache"};
    const char *slash = strrchr(path, '/');
    const char *name = slash ? slash + 1 : path;
    size_t size = strlen(name), digits = size;
    while (digits && strchr("0123456789.", name[digits - 1]))
        digits--;
    if (digits && digits < size && name[digits - 1] == '-')
        size = digits - 1;
    if (ends_with(name, size, "-fast"))
        size -= 5;
    else if (ends_with(name, size, "-lto"))
        size -= 4;
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        size_t length = strlen(names[i]);
        if (ends_with(name, size, names[i]) && (size == length || name[size - length - 1] == '-'))
            return 1;
    }
    return 0;
}

/* glibc passes main's arguments to a constructor. */
__attribute__((constructor)) static void record(int argc, char **argv, char **envp) {
    (void)envp;
    const char *log = getenv("SPT_COMPILE_LOG");
    if (!log || argc < 1 || !is_compiler(argv[0]))
        return;
    /* The programs that a compiler starts are part of this command. */
    unsetenv("LD_PRELOAD");
    char *cwd = getcwd(NULL, 0);
    char count[16];
    size_t size = (size_t)snprintf(count, sizeof count, "%d", argc) + 1;
    size += strlen(cwd ? cwd : "") + 1;
    for (int i = 0; i < argc; i++)
        size += strlen(argv[i]) + 1;
    char *row = malloc(size), *end = row;
    int fd = open(log, O_WRONLY | O_APPEND | O_CLOEXEC);
    if (cwd && row && fd >= 0) {
        end = stpcpy(end, count) + 1;
        end = stpcpy(end, cwd) + 1;
        for (int i = 0; i < argc; i++)
            end = stpcpy(end, argv[i]) + 1;
        /* One append for the whole row, so parallel compilers do not mix. */
        if (write(fd, row, size) != (ssize_t)size)
            fprintf(stderr, "record-compile-commands: could not record a command\n");
    } else {
        fprintf(stderr, "record-compile-commands: could not record a command\n");
    }
    if (fd >= 0)
        close(fd);
    free(row);
    free(cwd);
}
