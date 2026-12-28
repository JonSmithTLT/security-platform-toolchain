/* Which functions write g? Each name says it. Built with gcc -g -O2 -fno-inline */
#include <stdio.h>
#include <string.h>
struct node { struct node *next; int size; };
struct saved { long last; int size; int is_set; };
struct state { long last; long now; int count; int size; struct node *first; char name[41]; } g;
int load(FILE *f, struct saved *out) { return fread(out, sizeof(*out), 1, f) != 1; }
void use(long a) { if (a == 7) puts("seven"); }
int only_reads(FILE *f, struct node *n)
{
	int total = 0;
	for (; n; n = n->next) {
		if (g.now <= n->size) { use(g.now); break; }
		use(n->size + g.now);
		if (g.count > 3) { use(g.count); total += g.count; }
		else total += n->size;
	}
	while (total-- > g.count) { if (fgetc(f) == EOF) return g.count; use(g.now); }
	return total;
}
int writes_in_a_loop(FILE *f)
{
	struct saved s;
	int c;
	while ((c = fgetc(f)) != EOF) {
		switch (c) {
		case 1: if (load(f, &s)) return 1; if (s.size != 8) return 2; g.last = s.last; break;
		case 2: use(2); break;
		case 3: if (load(f, &s)) return 3; use(s.size); break;
		default: return 4;
		}
	}
	return 0;
}
void writes_back(long other) { long old = g.now; g.now = other; use(1); g.now = old; }
void restores(void) { long old = g.last; use(g.count); g.last = old; }
void names(void) { memcpy(g.name, "a name of thirty-two characters.", 32); }
/* No instruction reads g.first here. */
void unlinks(struct node *n, struct node *before)
{
	if (before) {
		before->next = n->next;
		if (n->next) n->next->size = before->size;
	} else {
		g.first = n->next;
		if (n->next) n->next->size = 0;
	}
	g.count--;
	use(n->size);
}
int main(int argc, char **argv)
{
	struct node n = { 0, argc };
	FILE *f = fopen(argv[0], "rb");
	if (!f) return 1;
	writes_back(argc); restores(); names(); unlinks(&n, argc > 2 ? &n : 0);
	return only_reads(f, &n) + writes_in_a_loop(f);
}
