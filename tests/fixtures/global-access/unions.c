/* Uses of bit fields in unions. Ghidra 12.2 can't read a pointer to one, and gives such a function no result at first.
   The offsets in `tight` move if anything changes the size or the alignment of a union. */
union only { unsigned low : 4; int s : 9; };
struct tight { char tag; union only o; char end; union { unsigned x : 20; struct { char a, b; } y; } n; short tail; };
union only *shared, table[8];

int pick(union only *p) { return p->low + p->s; }
void set(union only *p, int v) { p->low = v; }
int by_global(void) { return shared->low + table[3].s; }
int nested(struct tight *t) { t->tail = t->n.x; t->end = t->o.s; return t->n.y.b + t->tag; }
int none(int n) { return n * 3; }

int main(int count, char **words) {
    struct tight t = {(char)count, {1}, 2, {3}, 4};
    (void)words;
    shared = &t.o;
    set(&table[3], count);
    return pick(&t.o) + by_global() + nested(&t) + none(count);
}
