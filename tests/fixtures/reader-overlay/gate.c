/*
 * A program with code overlays: gate_low and gate_high are linked for one address, and so are their tables.
 * Ghidra puts one of the two into an address space of its own. Used for the recorded replies in
 * ../reader-find-replies.json. Build:
 *   gcc -O1 -g -no-pie -nostartfiles -fno-asynchronous-unwind-tables -ffile-prefix-map=$PWD=/work -o gate gate.c -Wl,-T,gate.ld
 */
#include <stdio.h>
#include <stdlib.h>

#define LOW __attribute__((section(".gate_low"), noinline, used))
#define HIGH __attribute__((section(".gate_high"), noinline, used))
#define LOW_ROWS __attribute__((section(".rows_low"), used))
#define HIGH_ROWS __attribute__((section(".rows_high"), used))

enum gate_state { GATE_SHUT, GATE_OPEN = 4 };
typedef struct {
    int step;
    enum gate_state state;
    const char *label;
} gate_t;

LOW_ROWS const char low_text[] = "gate low is open";
HIGH_ROWS const char high_text[] = "gate high is open";
LOW_ROWS const int low_rows[4] = {3, 1, 4, 1};
HIGH_ROWS const int high_rows[4] = {2, 7, 1, 8};
gate_t front_gate = {1, GATE_OPEN, "front gate"};

LOW int gate_low(int step)
{
    return low_rows[step & 3] + low_text[step & 7];
}

HIGH int gate_high(int step)
{
    return high_rows[step & 3] * high_text[step & 7];
}

__attribute__((noinline)) int gate_plain(gate_t *gate)
{
    return puts(gate->label) + gate->step * 3;
}

__attribute__((force_align_arg_pointer)) void _start(void)
{
    exit(gate_plain(&front_gate) == 77 ? gate_low(1) + gate_high(2) : 0);
}
