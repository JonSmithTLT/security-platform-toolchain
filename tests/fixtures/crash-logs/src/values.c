/* Each letter of the argument runs one step, in the order of main. Most steps are undefined behaviour. */
#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#define NI __attribute__((noinline))

static volatile int sink;
static int table[4];
static void *volatile keep;

NI static int add(int a, int b) { return a + b; }
NI static int divide(int a, int b) { return a / b; }
NI static int load(volatile int *p) { return *p; }
NI static int shift(int a, int b) { return a << b; }
NI static int look_up(int i) { return table[i]; }
NI static void read_past(char *p) { sink = p[8]; }
#ifdef WRAPPED
NI static void read_checked(char *p) { read_past(p); sink = 1; }
#define read_past read_checked
#endif
NI static void read_freed(char *p) { free(p); sink = ((char *)keep)[1]; } /* keep is p, but CodeQL does not know */
static void give_up(int sig) { (void)sig; abort(); }

/* Two bugs in one function. */
NI static void read_either(char *p, int second) {
  if (second) sink = p[9];
  else sink = p[8];
}
/* Two callers with a wrong index, four functions above the read. */
NI static void read_at(char *p, int i) { sink = p[i]; }
NI static void read_row(char *p, int i) { read_at(p, i); sink = 1; }
NI static void read_page(char *p, int i) { read_row(p, i); sink = 2; }
NI static void show_page(char *p) { read_page(p, 8); sink = 3; }
NI static void print_page(char *p) { read_page(p, 9); sink = 4; }
/* Two callers of qsort() that each hand over a null pointer. */
NI static int compare(const void *a, const void *b) { return **(int *const *)a - **(int *const *)b; }
NI static void sort_users(int *v) { int *all[] = {v, v + 1, 0}; qsort(all, 3, sizeof *all, compare); sink = *all[0]; }
NI static void sort_groups(int *v) { int *all[] = {v + 1, v, 0}; qsort(all, 3, sizeof *all, compare); sink = *all[1]; }

int main(int argc, char **argv) {
  const char *steps = argv[argc - 1];
  char *p = calloc(8, 1);
  keep = p;
  if (strchr(steps, 'g')) { signal(SIGSEGV, give_up); signal(SIGFPE, give_up); }
  if (strchr(steps, 'o')) sink = add(INT_MAX, argc);
  if (strchr(steps, 's')) sink = shift(1, 30 + argc);
  if (strchr(steps, 't')) sink = look_up(3 + argc);
  if (strchr(steps, 'P')) read_past(p);
  if (strchr(steps, 'F')) read_freed(p);
  if (strchr(steps, '1')) read_either(p, 0);
  if (strchr(steps, '2')) read_either(p, 1);
  if (strchr(steps, '3')) show_page(p);
  if (strchr(steps, '4')) print_page(p);
  if (strchr(steps, 'n')) sink = load((volatile int *)(size_t)(argc - 2));
  if (strchr(steps, 'd')) sink = divide(4, argc - 2);
  if (strchr(steps, 'u')) sort_users((int *)p);
  if (strchr(steps, 'r')) sort_groups((int *)p);
  if (strchr(steps, 'c')) abort();
  sink = 5;
  if (strchr(steps, 'e')) abort();
  return 0;
}
