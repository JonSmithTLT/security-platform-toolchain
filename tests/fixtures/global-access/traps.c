/* Uses of allocated memory that are easy to get wrong. It is never run, and it needs no library. */
#define APART __attribute__((noinline, noclone))

/* Pointers to different structs, at the same offset. */
struct last { int size; int spare; };
struct middle { int count; struct last *next; };
struct first { int mode; struct middle *next; };
struct first *chain;
APART void set_size(int to) { chain->next->next->size = to; }

/* Two functions that move a pointer for each other. */
char *text;
int back_other(char *at);
APART int back(char *at) { if (*at == ' ') { *at = 0; return back_other(at - 1); } return 1; }
APART int back_other(char *at) { if (*at == '\t') { *at = 0; return back(at - 1) + 1; } return 2; }
APART int trim(void) { return back(text + 50); }

/* Far more elements than anyone wants a row for. */
struct item { int id; int count; };
struct large { int used; struct item items[60000000]; };
struct large *large;
APART void *memset(void *to, int value, __SIZE_TYPE__ size) {
    for (volatile char *at = to; size; size--)
        *at++ = value;
    return to;
}
APART void clear_large(void) { memset(large, 0, 1 << 20); }

/* A struct used as an array of numbers. */
struct device { int control; int status; int data; int line; };
struct device *device;
APART void set_register(int which, int to) { ((int *)device)[which] = to; }

union number { int whole; float real; struct { short low, high; } half; };
struct tagged { int kind; union number number; int after; };
struct tagged *tagged;
APART void set_whole(int to) { tagged->number.whole = to; }

struct message { int length; struct item parts[]; };
struct message *message;
APART int third_part(void) { return message->parts[3].count; }
APART int any_part(int which) { return message->parts[which].count; }

/* The pointer is to a part in the middle. */
struct link { struct link *next; };
struct owner { int id; int flag; struct link link; };
struct link *newest;
APART void set_flag(int to) { ((struct owner *)((char *)newest - __builtin_offsetof(struct owner, link)))->flag = to; }
struct item *items;
APART int one_before(int which) { return items[which - 1].count; }

/* A number, not a pointer. */
unsigned long total;
void show(unsigned long value);
APART void show_total(void) { show(total + 5); }

/* A global, or new memory. */
void *allocate(unsigned long size);
struct item fixed;
struct item *either;
APART void choose(int which) { either = which ? &fixed : allocate(sizeof *either); }
APART void set_either(int to) { either->count = to; }

APART int exits(int which) { if (which == 1) return total * 3; if (which == 2) { show(7); return 9; } if (which == 3) { show(9); return total; } return 0; }

int start(int count) {
    void *volatile *from = (void *volatile *)0x7000;
    chain = from[0]; text = from[1]; large = from[2]; device = from[3]; tagged = from[4]; message = from[5];
    newest = from[6]; items = from[7];
    set_size(count); clear_large(); set_register(count, 1); set_whole(count); set_flag(count); show_total();
    choose(count); set_either(count);
    return trim() + third_part() + any_part(count) + one_before(count) + exits(count);
}
