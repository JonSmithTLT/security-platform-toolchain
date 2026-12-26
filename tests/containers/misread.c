/* A program in which Ghidra 12.2 misreads five functions and reports no error. qualify-reader.sh checks that check-export names
   these five and no other. Each kind was found in real programs. Build it for x86-64 with gcc -O2. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
struct sensor { int id; double value; char label[16]; struct sensor *next; };
struct config { int port; int verbose; struct sensor sensors[4]; } g_config = { 8080, 1, {{1, 2.5, "north", 0}} };
struct sensor *g_head;
unsigned char g_buffer[4096];
const volatile int g_enabled = 0;
int g_total;

/* 1. patched_off. A switch in a constant that says "off": the decompiler drops all of the body. */
__attribute__((noinline)) int patched_off(int a, int b) {
    if (g_enabled) {
#define S(n) g_total += a * n; if (b > n) { printf("step %d %d\n", n, g_total); g_buffer[n] = (unsigned char) b; }
        S(1) S(2) S(3) S(4) S(5) S(6) S(7) S(8) S(9) S(10) S(11) S(12) S(13) S(14) S(15) S(16) S(17) S(18) S(19) S(20)
    }
    return 0;
}
/* 2. bad_at_start. Data that no processor runs, at the start. */
__attribute__((noinline)) int bad_at_start(int a, int b) {
    if (a > 1000) puts("never seen");
    __asm__ volatile (".byte 0x06,0x07,0x0e,0x16,0x17,0x1e");
    for (int i = 0; i < a; i++) { g_total += i * a; printf("loop %d\n", g_total); g_buffer[i & 4095] ^= (unsigned char) a; }
    S(1) S(2) S(3) S(4) S(5) S(6)
    return g_total;
}
/* 3. bad_at_end. The same late in a long function: most of it is good. */
__attribute__((noinline)) int bad_at_end(int a, int b) {
    S(1) S(2) S(3) S(4) S(5) S(6) S(7) S(8) S(9) S(10) S(11) S(12)
    if (a == 77) __asm__ volatile (".byte 0x06,0x07");
    S(13) S(14)
    return g_total;
}
/* 4. lost_jump. A jump through a table that changes while the program runs. */
void *g_jump[4];
__attribute__((noinline)) int lost_jump(int a, int b) {
    if (!g_jump[0]) { g_jump[0] = &&one; g_jump[1] = &&two; g_jump[2] = &&three; g_jump[3] = &&four; }
    goto *g_jump[a & 3];
one: S(1) S(2) return 1;
two: S(3) S(4) return 2;
three: S(5) S(6) return 3;
four: S(7) S(8) return 4;
}
/* 5. cut_by_name, after a call of panic. A name that Ghidra knows as one that never returns, but here it does. */
__attribute__((noinline)) void panic(const char *a) { printf("%s\n", a); }
__attribute__((noinline)) int cut_by_name(int a, int b) {
    panic("x");
    S(1) S(2) S(3) S(4) S(5) S(6) S(7) S(8)
    return g_total;
}
/* The rest is good. These look suspicious. */
__attribute__((noinline)) void empty(void) { }
__attribute__((noinline)) void unused_parameters(int a, long b, char *c, double d) { int x = a; long y = b * 3; (void) c; (void) d; (void) x; (void) y; }
__attribute__((noinline)) int returns_zero(void) { return 0; }
__attribute__((noinline)) void traps(int a) { if (a) __builtin_trap(); g_total++; }
__attribute__((noinline)) void leaves(int a) { printf("bye %d\n", a); exit(a); }
__attribute__((noinline)) int good_switch(int a) {
    switch (a) { case 0: puts("a"); return 5; case 1: puts("b"); return 7; case 2: puts("c"); return 1; case 3: puts("d"); return 2;
                 case 4: puts("e"); return 9; case 5: puts("f"); return 11; case 6: puts("g"); return 3; default: return -1; }
}
__attribute__((noinline)) struct sensor *add_sensor(int id, double value, const char *label) {
    struct sensor *s = malloc(sizeof *s);
    if (!s) return NULL;
    s->id = id; s->value = value; strncpy(s->label, label, 15); s->label[15] = 0; s->next = g_head; g_head = s;
    return s;
}
/* The word halt_baddata as an ordinary text. */
__attribute__((noinline)) void prints_marker(void) { puts("halt_baddata(); /* WARNING: Bad instruction - Truncating control flow here */"); }
int main(int c, char **v) {
    int a = c;
    a += patched_off(a, c) + bad_at_start(a, c) + bad_at_end(a, c) + lost_jump(a, c) + cut_by_name(a, c) + good_switch(a) + returns_zero();
    empty(); unused_parameters(a, 1, v[0], 2.0); traps(a); prints_marker(); add_sensor(a, 3.5, v[0]);
    printf("%d %d\n", g_config.port, g_config.sensors[0].id);
    leaves(a);
}
