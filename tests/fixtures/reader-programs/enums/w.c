enum op { OP_NOP, OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_MOD, OP_AND, OP_OR, OP_LAST };
int g_acc;
__attribute__((noinline)) void w_do(int k) { g_acc = g_acc * 3 + k; }
__attribute__((noinline)) void w_switch(enum op o, int a) {
    switch (o) {
    case OP_NOP: w_do(11); w_do(a); break; case OP_ADD: w_do(a + 1); break; case OP_SUB: w_do(a - 9); w_do(4); break;
    case OP_MUL: w_do(a * 7); break; case OP_DIV: w_do(a / 3); break; case OP_MOD: w_do(a % 5); break;
    case OP_AND: w_do(a & 6); break; case OP_OR: w_do(a | 6); w_do(2); break; default: w_do(-1);
    }
}
int main(int c, char **v) { (void)v; w_switch((enum op)c, c); return g_acc; }
