/* Counts how often the programs of a container ask about a file of the projects, so that the speed of the disk does not matter.
   /etc/ld.so.preload loads it into each program, also into one that gets no environment. All add to one number in /count/looks. */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static unsigned long *looks;

__attribute__((constructor)) static void start(void) {
    int file = open("/count/looks", O_RDWR | O_CLOEXEC);
    if (file < 0) return;
    void *page = mmap(NULL, sizeof *looks, PROT_READ | PROT_WRITE, MAP_SHARED, file, 0);
    if (page != MAP_FAILED) looks = page;
    close(file);
}

/* Git names the files of a project from its top folder. What it keeps in .git, and what a program needs to start, does not count. */
static void count(const char *path) {
    if (!looks || !path || !*path || !strncmp(path, ".git/", 5) || strstr(path, "/.git/") || (*path == '/' && strncmp(path, "/projects/", 10))) return;
    __atomic_add_fetch(looks, 1, __ATOMIC_RELAXED);
}

#define COUNTED(type, name, parameters, values) \
    type name parameters { \
        static type (*real) parameters; \
        if (!real) real = dlsym(RTLD_NEXT, #name); \
        count(path); \
        return real values; \
    }

/* What glibc of Rocky Linux 8 calls stat and lstat. Since glibc 2.33 they have their own names, which would have to come in. */
COUNTED(int, __xstat, (int v, const char *path, struct stat *to), (v, path, to))
COUNTED(int, __lxstat, (int v, const char *path, struct stat *to), (v, path, to))
COUNTED(int, __fxstatat, (int v, int at, const char *path, struct stat *to, int flags), (v, at, path, to, flags))
COUNTED(int, __xstat64, (int v, const char *path, struct stat64 *to), (v, path, to))
COUNTED(int, __lxstat64, (int v, const char *path, struct stat64 *to), (v, path, to))
COUNTED(int, __fxstatat64, (int v, int at, const char *path, struct stat64 *to, int flags), (v, at, path, to, flags))
COUNTED(int, statx, (int at, const char *path, int flags, unsigned mask, struct statx *to), (at, path, flags, mask, to))
COUNTED(DIR *, opendir, (const char *path), (path))
