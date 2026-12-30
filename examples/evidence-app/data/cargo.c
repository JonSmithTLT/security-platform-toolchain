#include <stdlib.h>
#include <string.h>

struct cargo {
    size_t len;
    char *data;
    struct cargo *next;
};

int cargo_set(struct cargo *c, const char *from, size_t len)
{
    char *copy = malloc(len);
    if (copy == NULL || len == 0) {
        free(copy);
        return -1;
    }
    memcpy(copy, from, len);
    free(c->data);
    c->data = copy;
    c->len = len;
    return 0;
}

size_t cargo_total(const struct cargo *c)
{
    size_t total = 0;
    for (; c != NULL; c = c->next)
        total += c->len;
    return total;
}

void cargo_free(struct cargo *c)
{
    while (c != NULL) {
        struct cargo *next = c->next;
        free(c->data);
        free(c);
        c = next;
    }
}
