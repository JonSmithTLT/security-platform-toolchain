/* On a fatal signal, print each frame as module+offset with the module's load base, then die of the signal. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <execinfo.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "relayd.h"

static void crash_report(int sig)
{
    void *frames[32];
    int count = backtrace(frames, 32);

    fprintf(stderr, "relayd: fatal signal %d\n", sig);
    for (int i = 0; i < count; i++) {
        Dl_info info;

        if (dladdr(frames[i], &info) != 0 && info.dli_fname != NULL) {
            const char *module = strrchr(info.dli_fname, '/');

            module = module != NULL ? module + 1 : info.dli_fname;
            fprintf(stderr, "  #%d %p %s+0x%lx (load base %p)\n", i, frames[i], module,
                    (unsigned long)((uintptr_t)frames[i] - (uintptr_t)info.dli_fbase), info.dli_fbase);
        } else {
            fprintf(stderr, "  #%d %p\n", i, frames[i]);
        }
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

void install_crash_reporter(void)
{
    void *warm[1];

    /* The first backtrace loads the unwinder. Do that now rather than inside the handler. */
    backtrace(warm, 1);
    signal(SIGILL, crash_report);
    signal(SIGSEGV, crash_report);
    signal(SIGBUS, crash_report);
}
