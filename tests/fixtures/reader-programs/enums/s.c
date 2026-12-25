/* signedness, each enum alone */
enum u32 { U_ONE = 1, U_ALL = 0xFFFFFFFFu, U_HIGH = 0x80000000u };
enum s32 { S_MIN = -2147483647 - 1, S_NEG = -1, S_BIG = 0x7FFFFFFF };
enum s64 { L_NEG = -1, L_BIG = 0x7FFFFFFFFFFFFFFFLL };
enum bits { B_A = 1, B_B = 2, B_C = 0x80000000u };
struct s { enum u32 u; enum s32 s; enum s64 l; enum bits b; } g_s;
__attribute__((noinline)) int s_u(struct s *p) { return p->u == U_ALL ? 3 : 4; }
__attribute__((noinline)) int s_s(struct s *p) { p->s = S_NEG; return p->l == L_NEG ? 3 : 4; }
__attribute__((noinline)) int s_b(struct s *p) { p->b = B_C | B_A; return p->u == U_HIGH; }
__attribute__((noinline)) int s_int(int v) { return v == -1 ? (int)U_HIGH : 7; }
int main(int c, char **v) { (void)v; return s_u(&g_s) + s_s(&g_s) + s_b(&g_s) + s_int(c); }
