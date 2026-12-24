#include "d.h"
enum same_names { SN_X = 2, SN_Y = 1 };
enum subset { SB_A = 1, SB_B = 2, SB_C = 3 };
enum disjoint { DJ_C = 30, DJ_D = 40 };
enum sized { SZ_B = 1, SZ_C = 70000 };
enum identical { ID_A = 1, ID_B = 2 };
typedef enum { TB_A = 1, TB_B = 2 } td_dup_t;
enum kinds { KD_A = 1 };
enum signs { SG_C = 0xFFFFFFFFu, SG_D = 1 };
enum { BN_A = 1, BN_B = 2 } g_an_b;
enum same_names g1b = SN_X; enum subset g2b; enum disjoint g3b; enum sized g4b; enum identical g5b; td_dup_t g6b; enum kinds g7b; enum signs g8b;
__attribute__((noinline)) int b_same(enum same_names v) { return v == SN_X ? 7 : 8; }
__attribute__((noinline)) int b_dup(td_dup_t v) { return v == TB_A ? 7 : 8; }
__attribute__((noinline)) int b_sized(enum sized v) { return v == SZ_C ? 7 : 8; }
__attribute__((noinline)) int b_kinds(enum kinds v) { return v == KD_A ? 7 : 8; }
__attribute__((noinline)) int b_signs(enum signs v) { return v == SG_C ? 7 : 8; }
__attribute__((noinline)) int b_an(void) { return g_an_b == BN_B ? 7 : 8; }
__attribute__((noinline)) int b_local(int x) { enum mode_l { LB_ONE = 1, LB_TWO = 2 }; volatile enum mode_l k = (enum mode_l)x; return k == LB_TWO ? 7 : 8; }
int b_all(int c) { return b_same(c) + b_dup(c) + b_sized(c) + b_kinds(c) + b_signs(c) + b_an() + b_local(c) + g2b + g3b + g5b; }
