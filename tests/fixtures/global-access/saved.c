/* Memory that a function fills before or after it saves the address in a global. It is never run. */
#include <stdlib.h>

struct settings { char *name; int port; int limit; long keep[4]; };
struct entry { struct entry *next; int value; };
struct state { int mode; struct settings *settings; struct entry *entries; int count; };

struct settings *settings;
struct state *state, *made;
volatile int result;

/* A struct in the frame of main. defaults gets it before main saves the address, and limit_to after that. */
void defaults(struct settings *into) { into->port = 1200; into->keep[2] = 20; }
void limit_to(struct settings *into, int limit) { into->limit = limit; into->keep[1] = limit; }

/* New memory. */
void before_and_after(int mode)
{
    struct state *fresh = malloc(sizeof *fresh);
    if (!fresh) return;
    fresh->mode = mode;
    state = fresh;
    fresh->count = mode + 1;
}
void after(int mode) { made = calloc(1, sizeof *made); made->mode = mode; made->count = 3; }
void push(int value)
{
    struct entry *fresh = malloc(sizeof *fresh);
    fresh->value = value;
    fresh->next = state->entries;
    state->entries = fresh;
}
/* Only the first of two is saved. */
void one_of_two(void)
{
    struct state *first = calloc(1, sizeof *first), *second = calloc(1, sizeof *second);
    first->mode = 1;
    second->count = 2;
    made = first;
    free(second);
}
/* An argument. */
void adopt(struct settings *from) { from->port = 7; state->settings = from; }

int show(void) { return state->entries->value + state->settings->port + state->mode + made->count + settings->port; }

int main(int count, char **words)
{
    struct settings mine = {.name = words[0]}, other = {0};
    defaults(&mine);
    settings = &mine;
    limit_to(&mine, count);
    defaults(&other);
    before_and_after(count);
    after(count);
    push(count);
    one_of_two();
    adopt(&other);
    result = show() + other.limit;
    return result;
}
