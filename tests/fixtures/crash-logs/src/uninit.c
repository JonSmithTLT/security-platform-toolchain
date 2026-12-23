#include <stdio.h>
#include <stdlib.h>
__attribute__((noinline)) static int branch_on(const int *p) { if (*p) puts("set"); return 2; }
__attribute__((noinline)) static int use_unset(void) { int *volatile p = malloc(4); const int r = branch_on(p); free(p); return r; }
int main(void) { return use_unset() == 0; }
