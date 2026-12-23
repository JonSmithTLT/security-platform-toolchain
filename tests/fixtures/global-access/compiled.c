/* Synthetic fixture: every name and value is invented. What an optimizing compiler does with an index or a copy. */
typedef __SIZE_TYPE__ size_t;
struct range { int low; int high; };
struct plant {
    char name[16];
    int before[4];
    struct range ranges[10];
    int table[26];
    int last;
    void *owner;
};
struct entry { short id; short size; int weight; };
struct catalog { int count; int spare; struct entry entries[]; };
struct handler { void (*open)(struct plant *); void (*close)(int); };

struct plant first = {"north", {1}, {{1, 2}}, {3}, 4, 0};
struct plant second = {"south", {1}, {{1, 2}}, {3}, 4, 0};
struct range pairs[64] = {{1, 2}};
struct catalog catalog = {3, 0, {{1, 2, 3}, {4, 5, 6}, {7, 8, 9}}};
char title[] = "abc";
char buffer[64] = {1};
volatile int sink;

__attribute__((noinline)) void open_plant(struct plant *p) { p->last = 1; }
__attribute__((noinline)) void close_plant(int value) { sink = value; }
struct handler handlers[2] = {{open_plant, close_plant}, {0, close_plant}};

struct wide { int a, b, c, d; long long e; };
struct wide wides[100];
struct node { struct node *next; int value; };
struct node third = {0, 3};
struct node second_node = {&third, 2};
struct node head = {&second_node, 1};
struct node *list = &head;
struct flags { unsigned enabled : 1, mode : 3, count : 12, rest : 16; };
struct flags flags[4] = {{1, 2, 3, 4}};
const char digits[] = "0123456789abcdef";
int *many[2000] = {[3] = &first.before[1], [1500] = &first.last};
struct work { struct range *where; int by; };

/* The compiler calls these two for a struct. */
void *memcpy(void *to, const void *from, size_t size)
{
    for (size_t i = 0; i < size; i++) ((char *)to)[i] = ((const char *)from)[i];
    return to;
}
void *memset(void *to, int value, size_t size)
{
    for (size_t i = 0; i < size; i++) ((char *)to)[i] = (char)value;
    return to;
}

#ifdef __thumb__
void __aeabi_memcpy4(void *to, const void *from, size_t size) { memcpy(to, from, size); }
void __aeabi_memclr4(void *to, size_t size) { memset(to, 0, size); }
#endif

#define KEEP __attribute__((noinline, used))
KEEP void before_first(int i) { first.ranges[i - 1].low = 5; }
KEEP int from_letter(int c) { return pairs[c - 'a'].high; }
KEEP int letter_of_table(int c) { return first.table[c - 'a']; }
KEEP int downward(void) { int sum = 0; for (int i = 63; i >= 0; i--) sum = sum * 3 + pairs[i].high; return sum; }
KEEP void copy_all(void) { second = first; }
KEEP void clear_all(void) { second = (struct plant){{0}}; }
KEEP void set_letters(int i) { title[i] = 'x'; title[2] = 'y'; }
KEEP int get_byte(int i) { return buffer[i] + buffer[5]; }
KEEP int of_entry(int i) { return catalog.entries[i].size; }
KEEP void set_entry(void) { catalog.entries[1].id = 44; }
KEEP void choose(int which) { (which ? &first : &second)->last = 7; }
KEEP void call_handler(int i) { handlers[i].open(&first); }
KEEP int one_of_two(int x) { return x > 3 ? first.ranges[2].low : first.ranges[2].high; }
KEEP int sum_late(void) { int sum = 0; for (int i = 0; i < 100; i++) sum += (int)wides[i].e; return sum; }
KEEP void set_middle(int v) { for (int i = 0; i < 100; i++) wides[i].c = v; }
KEEP void clear_wides(void) { memset(wides, 0, sizeof wides); }
KEEP void clear_last_wides(void) { memset(&wides[70], 0, 30 * sizeof wides[0]); }
KEEP int walk(void) { int sum = 0; for (struct node *n = list; n; n = n->next) sum += n->value; return sum; }
KEEP void set_mode(int i, int mode) { flags[i].mode = mode; }
KEEP void add_count(int i) { flags[i].count += 3; }
KEEP char digit(int i) { return digits[i & 15]; }
KEEP int from_many(int i) { return *many[i]; }
KEEP void do_work(struct work *w) { w->where->high = w->by; }
KEEP void local_struct(int v) { struct work w = {&first.ranges[3], v}; first.last = 2; do_work(&w); }
KEEP void take(int *p) { *p = 6; }
KEEP int give(void) { int local = 1; take(&first.last); take(&local); return local; }
KEEP int next_of(struct wide *p) { return p[1].d; }

void _start(int i)
{
    before_first(i); copy_all(); set_letters(i); set_entry(); choose(i); call_handler(i & 1);
    sink = from_letter(i) + letter_of_table(i) + downward() + get_byte(i) + of_entry(i) + one_of_two(i);
    clear_all();
    set_middle(i); clear_last_wides(); set_mode(i, 3); add_count(i); local_struct(i);
    sink = sum_late() + walk() + digit(i) + from_many(i) + give() + next_of((struct wide *)(long)i);
    clear_wides();
    for (;;) { }
}
