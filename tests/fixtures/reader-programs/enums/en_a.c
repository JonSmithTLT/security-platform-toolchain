#include "en.h"
/* same enum name in two files, different values */
enum mode { MODE_OFF = 0, MODE_FAST = 1, MODE_SAFE = 2 };
enum mode g_mode_a = MODE_FAST;
struct msg g_msg;
int g_last;
__attribute__((noinline)) void en_log(int code) { g_last += code; }
__attribute__((noinline)) int en_switch(enum color c) {
    switch (c) {
    case COLOR_RED: en_log(100); return 3;
    case COLOR_GREEN: en_log(200); return 17;
    case COLOR_BLUE: en_log(300); return 90;
    case COLOR_VIOLET: en_log(400); return 41;
    }
    return -1;
}
__attribute__((noinline)) int en_flags(struct msg *m) {
    m->perm = PERM_READ | PERM_EXEC;
    m->hist[1] = PERM_WRITE | PERM_ADMIN;
    if (m->perm & PERM_ADMIN) en_log(7);
    return m->hist[2] == PERM_RW;
}
__attribute__((noinline)) enum err en_err(struct msg *m, int x) {
    if (x == 1) { m->err = ERR_IO; return ERR_IO; }
    if (m->err == ERR_AUTH) return ERR_BUSY;
    return ERR_OK;
}
/* the enum constant leaves through a plain int, so its type is lost */
__attribute__((noinline)) int en_int(int x) { if (x == COLOR_VIOLET) return ERR_AUTH; return ERR_BUSY; }
__attribute__((noinline)) void en_state(struct msg *m) {
    if (m->state == ST_ALIAS) m->state = ST_DONE;
}
__attribute__((noinline)) void en_wide(struct msg *m) {
    if (m->wide == WIDE_BIG) m->wide = WIDE_TOP;
}
__attribute__((noinline)) void en_tiny(struct msg *m) {
    if (m->ts == TS_NEG) m->tu = TU_HIGH;
}
__attribute__((noinline)) void en_alias(struct msg *m) {
    m->alias = COLOR_BLUE; m->td = TD_TWO; m->anon = ANON_Y;
}
__attribute__((noinline)) int en_union(struct msg *m) {
    if (m->v.c == COLOR_BLUE) m->v2.f = 1.5f;
    m->inl.right = 4;
    return m->v.i;
}
__attribute__((noinline)) int en_mode_a(enum mode m) { return m == MODE_SAFE ? 55 : 66; }
__attribute__((noinline)) int en_handler(struct msg *m) { return m->handler ? m->handler(3, "x") : 0; }
/* a value that no member and no OR of members gives */
__attribute__((noinline)) void en_odd(struct msg *m) { m->color = (enum color)77; m->perm = (enum perm)0x900; }
enum Shade g_shade = SHADE_A; enum SHADE g_shade_up = SHADE_UP_B;
int main(int argc, char **argv) {
    (void)argv;
    return en_switch(argc) + en_flags(&g_msg) + en_err(&g_msg, argc) + en_int(argc) + en_union(&g_msg)
        + en_mode_a(argc) + en_handler(&g_msg) + en_b_entry(argc)
        + (en_state(&g_msg), en_wide(&g_msg), en_tiny(&g_msg), en_alias(&g_msg), en_odd(&g_msg), 0);
}
