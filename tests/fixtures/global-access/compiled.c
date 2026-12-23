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

void _start(int i)
{
    before_first(i); copy_all(); set_letters(i); set_entry(); choose(i); call_handler(i & 1);
    sink = from_letter(i) + letter_of_table(i) + downward() + get_byte(i) + of_entry(i) + one_of_two(i);
    clear_all();
    for (;;) { }
}
