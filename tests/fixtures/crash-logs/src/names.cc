// More planted bugs, one for each case name: names that two functions share, and frames of libraries around a bug.
#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <functional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#define NI __attribute__((noinline))

extern "C" int play(int which);
static volatile int sink;

// One name for two functions: overloads, specializations, operators and classes without a name of their own.
struct Head { int *p; };
struct Body { int *p; };
NI void load(const Head &h) { sink = h.p[2]; }
NI void load(const Body &b) { sink = b.p[6] - 1; }
NI void load_all(int which) { which ? load(Head{new int[2]}) : load(Body{new int[6]}); sink = 1; }
template <class T> NI void check(const T &);
template <> NI void check<Head>(const Head &h) { sink = h.p[2]; }
template <> NI void check<Body>(const Body &b) { sink = b.p[6] - 1; }
NI void check_all(int which) { which ? check(Head{new int[2]}) : check(Body{new int[6]}); sink = 1; }
NI std::ostream &operator<<(std::ostream &out, const Head &h) { return out << h.p[2]; }
NI std::ostream &operator<<(std::ostream &out, const Body &b) { return out << b.p[6] - 1; }
NI void print_all(int which) { std::ostringstream out; which ? out << Head{new int[2]} : out << Body{new int[6]}; sink = 1; }
struct Step { virtual ~Step() {} virtual void run() = 0; };
namespace {
struct Pack : Step { int *p = new int[3]; NI void run() override { sink = p[3]; } };
struct Seal : Step { int *p = new int[5]; NI void run() override { sink = p[5] ^ 7; } };
}  // namespace
NI void run_steps(std::vector<Step *> steps) { for (auto *step : steps) step->run(); }

// Lambdas that a queue or a thread runs.
struct Queue {
  std::deque<std::function<void()>> jobs;
  NI void drain() { while (!jobs.empty()) { auto job = std::move(jobs.front()); jobs.pop_front(); job(); } }
};
NI void queue_head(Queue &q) { int *p = new int[4]; q.jobs.push_back([p] { sink = p[4]; }); }
NI void queue_body(Queue &q) { int *p = new int[9]; q.jobs.push_back([p] { sink = p[9] * 2 + 1; }); }
NI void start_reader() { int *p = new int[4]; std::thread t([p] { sink = p[4]; }); t.join(); }
NI void start_writer() { int *p = new int[7]; std::thread t([p] { sink = p[7] + 3; }); t.join(); }
static int hits, misses;
NI void count_hits() { auto add = [] { for (int i = 0; i < 2000; i++) hits++; }; std::thread a(add), b(add); a.join(); b.join(); }
NI void count_misses() { auto add = [] { for (int i = 0; i < 2000; i++) misses += 3; }; std::thread a(add), b(add); a.join(); b.join(); }

// Library frames between the bug and its caller, or above the bug.
struct Rec { int *p; };
NI bool by_id(const Rec &a, const Rec &b) { return a.p[2] < b.p[0]; }
NI void sort_recs() { std::vector<Rec> v; for (int i = 0; i < 40; i++) v.push_back({new int[2]()}); std::sort(v.begin(), v.end(), by_id); sink = 1; }
NI int by_key(const void *, const void *) { return (new int[2])[2]; }
NI void sort_keys() { int v[4] = {1, 2, 3, 4}; qsort(v, 4, sizeof *v, by_key); sink = v[0]; }
NI void need(int ok) { assert(ok && "need"); sink = 1; }
NI void need_name() { need(sink); sink = 1; }
NI void need_size() { need(sink * 2); sink = 2; }
NI void in_thread() { std::thread t([] { need(sink * 3); }); t.join(); }
NI void release(char *p) { free(p); sink = 1; }
NI void close_in() { char *p = (char *)malloc(5000), *q = (char *)malloc(10); release(p); release(p); free(q); }
NI void close_out() { char *p = (char *)malloc(5000), *q = (char *)malloc(10); release(p); release(p); free(q); sink = 2; }
struct Early { NI explicit Early(const char *name) { if (getenv(name)) sink = (new int[1])[1]; } };
static Early early("EARLY");

// One bug that a tool describes in several ways.
NI int item(const int *p, long i) { return p[i]; }
NI int to_int(double d) { return (int)d; }
NI char *new_text(size_t n) { char *p = (char *)malloc(n); p[0] = 1; return p; }
static char *volatile text;
NI void lose_name() { text = new_text(20); text = nullptr; }
NI void lose_page() { text = new_text(5000); text = nullptr; }
NI int spin(int);
NI int turn(int n) { volatile char pad[100]; pad[n % 100] = 1; return spin(n + 1) + pad[3]; }
NI int spin(int n) { volatile char pad[300]; pad[n % 100] = 1; return turn(n + 1) + pad[3]; }

int main(int argc, char **argv) {
  const std::string name = argc > 1 ? argv[1] : "";
  if (name == "play-wav") sink = play(0);
  if (name == "play-gif") sink = play(1);
  if (name == "load-head") load_all(1);
  if (name == "load-body") load_all(0);
  if (name == "check-head") check_all(1);
  if (name == "check-body") check_all(0);
  if (name == "print-head") print_all(1);
  if (name == "print-body") print_all(0);
  if (name == "pack") run_steps({new Pack});
  if (name == "seal") run_steps({new Seal});
  if (name == "queue-head") { Queue q; queue_head(q); q.drain(); }
  if (name == "queue-body") { Queue q; queue_body(q); q.drain(); }
  if (name == "start-reader") start_reader();
  if (name == "start-writer") start_writer();
  if (name == "count-hits") count_hits();
  if (name == "count-misses") count_misses();
  if (name == "sort-recs") sort_recs();
  if (name == "sort-keys") sort_keys();
  if (name == "need-name") need_name();
  if (name == "need-size") need_size();
  if (name == "in-thread") in_thread();
  if (name == "close-in") close_in();
  if (name == "close-out") close_out();
  if (name == "item-near") sink = item(new int[8], 8);
  if (name == "item-far") sink = item(new int[8], 1L << 40);
  if (name == "cast-nan") sink = to_int(0.0 / sink);
  if (name == "cast-inf") sink = to_int(1.0 / sink);
  if (name == "cast-big") sink = to_int(1e20);
  if (name == "lose-name") lose_name();
  if (name == "lose-page") lose_page();
  if (name == "turn") sink = turn(1);
  return 0;
}
