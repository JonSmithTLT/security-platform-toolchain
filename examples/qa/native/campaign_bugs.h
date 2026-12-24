/*
 * Planted-bug campaign target: eight bugs that a fuzzer must find.
 *
 * Benign: every bug damages only this process. Each bug sits behind a
 * three-byte key that is checked one byte at a time, with a volatile write
 * between the checks so the compiler cannot merge them into one comparison.
 * Every matched byte is then a new coverage edge, so libFuzzer and AFL++ can
 * reach each bug without a dictionary or cmplog.
 *
 *   key  bug                      sanitizer build (libFuzzer)  plain build (AFL++)
 *   HOF  heap read overflow       heap-buffer-overflow         silent
 *   UAF  read after free          heap-use-after-free          silent
 *   SBO  stack read overflow      stack-buffer-overflow        silent
 *   DFR  double free              double-free                  glibc abort
 *   NUL  write through NULL       SEGV                         SIGSEGV
 *   DIV  integer divide by zero   FPE                          SIGFPE
 *   ABR  abort()                  deadly signal                SIGABRT
 *   LOP  endless loop             (file build only)            hang
 *
 * tests/containers/qualify_qa.py holds the same table as PLANTED_BUGS and checks the
 * images against it. Build with -DSPT_FIXED to get the "patched" target, in
 * which every key is still recognised but no bug fires.
 */
#ifndef SPT_CAMPAIGN_BUGS_H
#define SPT_CAMPAIGN_BUGS_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static volatile int spt_sink;
static volatile int spt_depth;

#ifdef SPT_FIXED
#define SPT_FIRE(call) ((void)0)
#else
#define SPT_FIRE(call) call
#endif

__attribute__((noinline)) static void spt_heap_overflow(void) {
    char *buf = (char *)malloc(8);
    if (!buf) {
        return;
    }
    memset(buf, 'h', 8);
    volatile size_t idx = 8;
    spt_sink = buf[idx];
    free(buf);
}

__attribute__((noinline)) static void spt_use_after_free(void) {
    char *buf = (char *)malloc(16);
    if (!buf) {
        return;
    }
    memset(buf, 'u', 16);
    free(buf);
    char *volatile stale = buf;
    spt_sink = stale[0];
}

__attribute__((noinline)) static void spt_stack_overflow(void) {
    char arr[8];
    memset(arr, 's', sizeof(arr));
    volatile size_t idx = 8;
    spt_sink = arr[idx];
}

__attribute__((noinline)) static void spt_double_free(void) {
    char *buf = (char *)malloc(16);
    if (!buf) {
        return;
    }
    free(buf);
    char *volatile again = buf;
    free(again);
}

__attribute__((noinline)) static void spt_null_write(void) {
    /* Both the pointer and the store are volatile: gcc -O1 deletes a plain store through it. */
    volatile int *volatile ptr = NULL;
    *ptr = 1;
}

__attribute__((noinline)) static void spt_divide_by_zero(void) {
    volatile int zero = 0;
    spt_sink = 100 / zero;
}

__attribute__((noinline)) static void spt_abort(void) {
    abort();
}

#ifdef SPT_WITH_HANG
__attribute__((noinline)) static void spt_endless_loop(void) {
    for (;;) {
        spt_sink++;
    }
}
#endif

/* Each step is its own branch: k0, then k1, then k2. */
#define SPT_KEY(d, k0, k1, k2)                       \
    ((d)[0] == (k0) && (spt_depth = 1, (d)[1] == (k1)) && (spt_depth = 2, (d)[2] == (k2)))

static int spt_campaign_one_input(const uint8_t *data, size_t size) {
    spt_depth = 0;
    if (size < 3) {
        return 0;
    }
    if (SPT_KEY(data, 'H', 'O', 'F')) {
        SPT_FIRE(spt_heap_overflow());
        return 1;
    }
    if (SPT_KEY(data, 'U', 'A', 'F')) {
        SPT_FIRE(spt_use_after_free());
        return 1;
    }
    if (SPT_KEY(data, 'S', 'B', 'O')) {
        SPT_FIRE(spt_stack_overflow());
        return 1;
    }
    if (SPT_KEY(data, 'D', 'F', 'R')) {
        SPT_FIRE(spt_double_free());
        return 1;
    }
    if (SPT_KEY(data, 'N', 'U', 'L')) {
        SPT_FIRE(spt_null_write());
        return 1;
    }
    if (SPT_KEY(data, 'D', 'I', 'V')) {
        SPT_FIRE(spt_divide_by_zero());
        return 1;
    }
    if (SPT_KEY(data, 'A', 'B', 'R')) {
        SPT_FIRE(spt_abort());
        return 1;
    }
#ifdef SPT_WITH_HANG
    if (SPT_KEY(data, 'L', 'O', 'P')) {
        SPT_FIRE(spt_endless_loop());
        return 1;
    }
#endif
    return 0;
}

#endif /* SPT_CAMPAIGN_BUGS_H */
