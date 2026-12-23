// One planted bug for each case name. build.sh compiles this file in several ways and keeps what each case prints.
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <pthread.h>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <vector>
#define NI __attribute__((noinline))

static volatile int sink;
static char *block;  // 8 bytes on the heap

// Recursion: with an end, and without one.
NI int visit(int depth, char *p) { return depth ? visit(depth - 1, p) + 1 : p[8]; }
NI int endless(int n) { char pad[64]; memset(pad, n, sizeof pad); sink = pad[n & 63]; return endless(n + 1) + pad[1]; }
NI int endless_from_load() { return endless(1) + 1; }
NI int endless_from_save() { return endless(1) + 2; }
NI int parse_list(int n);
NI int parse_item(int n) { char pad[64]; memset(pad, n, sizeof pad); sink = pad[n & 63]; return parse_list(n + 1) + pad[n & 63]; }
NI int parse_list(int n) { char pad[200]; memset(pad, n, sizeof pad); sink = pad[n & 63]; return parse_item(n + 1) + pad[n & 63]; }
NI int parse_all() { return parse_item(1) + 1; }

// Names that are hard to read.
namespace deep {
template <class T> NI T pull(T *p, int i) { return p[i]; }
template <class K, class V> struct Tree {
  template <class F> NI auto each(F f, std::map<K, std::vector<V>> &m) -> decltype(f(m)) { return f(m); }
};
struct Msg { int *p; NI operator bool() const { return p[2] != 0; } };
struct Pkt { int *p; NI operator bool() const { return p[2] != 0; } };
struct Own { int x; NI static void *operator new(size_t n) { char *q = (char *)malloc(n); q[n] = 1; return q; } };
struct Lent { int x; NI static void *operator new(size_t n) { char *q = (char *)malloc(n); q[n] = 2; return q; } };
struct Held { int *p; NI explicit Held(int *q) : p(q) { sink = p[2]; } };
struct Row { int *p; NI int operator()(int i) const { return p[i]; } NI int operator<(int i) const { return p[i]; } };
}  // namespace deep
namespace { NI int hidden(char *p) { return p[8]; } }
NI __attribute__((abi_tag("v2"))) int tagged(char *p) { return p[8]; }
NI int pull_int() { return deep::pull<int>(new int[2], 2) + 1; }
NI int pull_long() { return deep::pull<long>(new long[2], 2); }
NI int each_row() {
  std::map<std::string, std::vector<std::pair<int, std::string>>> m;
  deep::Tree<std::string, std::pair<int, std::string>> tree;
  int *p = new int[2];
  return tree.each([p](auto &rows) { return (int)rows.size() + p[2]; }, m);
}
NI int read_msg() { deep::Msg m{new int[2]}; return (bool)m; }
NI int read_pkt() { deep::Pkt m{new int[2]}; return (bool)m; }
NI int make_own() { return new deep::Own != nullptr; }
NI int make_lent() { return new deep::Lent != nullptr; }
NI int hold() { deep::Held h(new int[2]); return 0; }
NI int call_row() { return deep::Row{new int[2]}(2); }
NI int less_row() { return deep::Row{new int[2]} < 2; }
NI int read_hidden() { return hidden(block) + 1; }
NI int read_tagged() { return tagged(block) + 1; }
NI int run_later() { int *p = new int[2]; std::function<int(int)> f = [p](int i) { return p[i]; }; return f(2) + 1; }

// A crash inside a C library function, from two callers.
NI void copy_name(const char *s) { char *d = (char *)malloc(4); memcpy(d, s, strlen(s)); sink = d[0]; free(d); }
NI void print_name(const char *s) { char *d = (char *)malloc(4); snprintf(d, strlen(s) + 1, "%s", s); sink = d[0]; free(d); }

// Exceptions that nobody catches.
NI void fail_load() { throw std::runtime_error("load"); }
NI void fail_save() { throw std::out_of_range("save"); }
NI void load_noexcept() noexcept { fail_load(); }
NI void save_noexcept() noexcept { fail_save(); }
NI void bad_index() { std::vector<int> v(2); sink = v.at(5 + sink); }

// One bug in a signal handler that interrupts three functions.
NI void on_signal(int) { sink = block[8]; }
NI void work_raise() { raise(SIGUSR1); }
NI void work_kill() { kill(getpid(), SIGUSR1); for (;;) sink = sink + 1; }
NI void work_alarm() { ualarm(20000, 0); for (;;) sink = sink + 2; }

// Threads.
NI int read_past(char *p) { return p[8]; }
NI void *idle(void *) { return nullptr; }
NI void *reader(void *p) { sink = read_past((char *)p); return nullptr; }
static int *volatile nowhere;
NI int load_null() { return *nowhere; }
NI void *null_reader(void *) { usleep(100000); sink = load_null(); return nullptr; }
NI void *sleeper(void *) { for (;;) pause(); }
static int counter, other_counter;
NI void add_fast() { for (int i = 0; i < 1000; i++) counter++; }
NI void add_slow() { for (int i = 0; i < 1000; i++) counter += 2; }
NI void add_other() { for (int i = 0; i < 1000; i++) other_counter++; }
NI void *fast(void *) { add_fast(); return nullptr; }
NI void *slow(void *) { add_slow(); return nullptr; }
NI void *other(void *) { add_other(); return nullptr; }
NI void start_two(void *(*f)(void *), void *(*g)(void *)) {
  pthread_t a, b;
  pthread_create(&a, nullptr, f, block);
  pthread_create(&b, nullptr, g, block);
  pthread_join(a, nullptr);
  pthread_join(b, nullptr);
}
static pthread_mutex_t left = PTHREAD_MUTEX_INITIALIZER, right = PTHREAD_MUTEX_INITIALIZER;
NI void lock_left_right() { pthread_mutex_lock(&left); pthread_mutex_lock(&right); pthread_mutex_unlock(&right); pthread_mutex_unlock(&left); }
NI void lock_right_left() { pthread_mutex_lock(&right); pthread_mutex_lock(&left); pthread_mutex_unlock(&left); pthread_mutex_unlock(&right); }

static char *volatile lost;
NI void leak_small() { lost = (char *)malloc(24); lost = nullptr; }
NI void leak_large() { lost = (char *)malloc(4000); lost = nullptr; }

#define CASE(text, ...) if (name == text) { __VA_ARGS__; }
int main(int argc, char **argv) {
  const std::string name = argc > 1 ? argv[1] : "";
  block = (char *)malloc(8);
  signal(SIGUSR1, on_signal);
  signal(SIGALRM, on_signal);
  CASE("visit3", sink = visit(3, block))
  CASE("visit30", sink = visit(30, block))
  CASE("endless-load", sink = endless_from_load())
  CASE("endless-save", sink = endless_from_save())
  CASE("mutual-item", sink = parse_item(1))
  CASE("mutual-list", sink = parse_list(1))
  CASE("mutual-all", sink = parse_all())
  CASE("pull-int", sink = pull_int())
  CASE("pull-long", sink = pull_long())
  CASE("each-row", sink = each_row())
  CASE("run-later", sink = run_later())
  CASE("read-msg", sink = read_msg())
  CASE("read-pkt", sink = read_pkt())
  CASE("make-own", sink = make_own())
  CASE("make-lent", sink = make_lent())
  CASE("hold", sink = hold())
  CASE("call-row", sink = call_row())
  CASE("less-row", sink = less_row())
  CASE("read-hidden", sink = read_hidden())
  CASE("read-tagged", sink = read_tagged())
  CASE("copy-name", copy_name("a long name"))
  CASE("print-name", print_name("a long name"))
  CASE("fail-load", fail_load())
  CASE("fail-save", fail_save())
  CASE("bad-index", bad_index())
  CASE("load-noexcept", load_noexcept())
  CASE("save-noexcept", save_noexcept())
  CASE("signal-raise", work_raise())
  CASE("signal-kill", work_kill())
  CASE("signal-alarm", work_alarm())
  CASE("thread-one", start_two(reader, idle))
  CASE("thread-null", start_two(sleeper, null_reader))
  CASE("race-fast-slow", start_two(fast, slow))
  CASE("race-slow-fast", start_two(slow, fast))
  CASE("race-other", start_two(other, other))
  CASE("lock-order", lock_left_right(); lock_right_left())
  CASE("lock-order-turned", lock_right_left(); lock_left_right())
  CASE("leak-small", leak_small())
  CASE("leak-both", leak_large(); leak_small())
  return 0;
}
