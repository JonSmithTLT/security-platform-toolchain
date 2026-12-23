#include "d.h"
enum same_names { SN_X = 1, SN_Y = 2 };                 /* other file: same names, other values */
enum subset { SB_A = 1, SB_B = 2 };                     /* other file: more members */
enum disjoint { DJ_A = 1, DJ_B = 2 };                   /* other file: other names, other values */
enum __attribute__((packed)) sized { SZ_A = 1 };        /* other file: 4 bytes */
enum identical { ID_A = 1, ID_B = 2 };                  /* other file: identical */
typedef enum { TA_A = 1, TA_B = 2 } td_dup_t;           /* other file: same typedef name, other names, same values */
struct kinds { int k; };                                /* other file: an enum of this name */
enum signs { SG_A = -1, SG_B = 1 };                     /* other file: unsigned, 0xFFFFFFFF */
enum { AN_A = 1, AN_B = 2 } g_an_a;                     /* two anonymous enums here, one there */
enum { AN2_A = 1, AN2_B = 2 } g_an2_a;
enum same_names g1a = SN_X; enum subset g2a; enum disjoint g3a; enum sized g4a; enum identical g5a; td_dup_t g6a; struct kinds g7a; enum signs g8a;
__attribute__((noinline)) int a_same(enum same_names v) { return v == SN_X ? 5 : 6; }
__attribute__((noinline)) int a_dup(td_dup_t v) { return v == TA_A ? 5 : 6; }
__attribute__((noinline)) int a_sized(enum sized v) { return v == SZ_A ? 5 : 6; }
__attribute__((noinline)) int a_signs(enum signs v) { return v == SG_A ? 5 : 6; }
__attribute__((noinline)) int a_an2(void) { return g_an2_a == AN2_B ? 5 : 6; }
__attribute__((noinline)) int a_local(int x) { enum mode_l { LA_ONE = 1, LA_TWO = 2 }; enum mode_l l = (enum mode_l)x; volatile enum mode_l k = l; return k == LA_TWO ? 5 : 6; }
int b_all(int);
int main(int c, char **v) { (void)v; return a_same(c) + a_dup(c) + a_sized(c) + a_signs(c) + a_an2() + a_local(c) + b_all(c) + g2a + g3a + g5a + g7a.k + g_an_a; }
