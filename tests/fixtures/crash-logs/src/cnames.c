/* Functions with names that the C library has too, or almost. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define NI __attribute__((noinline))
static volatile int sink;
NI static int first(const int *p) { return p[2] + 1; }
NI static int message(const int *p) { int r = first(p); sink = r; return r + 1; }
NI static int log_in(void) { int r = message(malloc(8)); sink = r; return r; }
NI static int log_out(void) { int r = message(malloc(8)); sink = r; return r + 2; }
NI static int clone(const int *p) { return p[3]; }
NI static int copy_list(void) { int r = clone(malloc(8)); sink = r; return r + 1; }
NI static int _send(const int *p) { return p[2] * 5; }
NI static int flush(void) { int r = _send(malloc(8)); sink = r; return r + 3; }
int main(int argc, char **argv) {
  const char *name = argc > 1 ? argv[1] : "";
  if (!strcmp(name, "log-in")) sink = log_in();
  if (!strcmp(name, "log-out")) sink = log_out();
  if (!strcmp(name, "copy-list")) sink = copy_list();
  if (!strcmp(name, "flush")) sink = flush();
  return 0;
}
