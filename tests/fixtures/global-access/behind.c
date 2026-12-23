/* State in allocated memory, with only a pointer to it in a global. One function for each way to a field. */
#include <stdlib.h>
#include <string.h>

struct reading { int value; struct reading *next; };
struct channel { char label[16]; int rate; struct reading *latest; };
struct station {
    int mode;
    short port;
    char title[24];
    struct channel channels[4];
    struct reading *history;
    struct station *backup;
    char *packet;
    unsigned on : 1, level : 4;
    int counts[2];
};

struct station *station;
struct station fixed;
struct station *known = &fixed;
struct channel *spare;

int by_name(void) { return station->port; }
void set_name(int port) { station->port = port; }
void by_parameter(struct station *it) { it->mode = 3; }
void calls_by_parameter(void) { by_parameter(station); }
struct station *getter(void) { return station; }
void by_getter(void) { getter()->mode += 2; }
int through_two(void) { return station->backup->port; }
int by_index(int at) { return station->channels[at].rate; }
int by_two_pointers(int at) { return station->channels[at].latest->value; }
void field_address(int *place) { *place = 7; }
void calls_field_address(void) { field_address(&station->channels[2].rate); }
int walk(void) {
    int sum = 0;
    for (struct reading *it = station->history; it; it = it->next)
        sum += it->value;
    return sum;
}
void drop(int value) {
    for (struct reading **up = &station->history; *up; up = &(*up)->next)
        if ((*up)->value == value) {
            *up = (*up)->next;
            return;
        }
}
void library(const char *text) { memcpy(station->title, text, 8); }
void copy_text(const char *text) { strncpy(station->title, text, 20); }
void reset(void) { memset(station, 0, sizeof *station); }
void two_at_once(void) { station->mode = 1; station->port = 2; }
void set_level(int level) { station->level = level; }
int parse(const char *at) { return *at ? parse(at + 3) + parse(at + 5) + parse(at + 9) + parse(at + 14) + parse(at + 2) : 1; }
int calls_parse(void) { return parse(station->packet); }
int by_known(void) { return known->port; }
int either(int which) { return (which ? station->channels : spare)->rate; }
void unrelated(struct station *it) { it->mode = 9; }

int main(int count, char **words) {
    station = calloc(1, sizeof *station);
    station->mode = count;
    set_name(count);
    calls_by_parameter();
    by_getter();
    calls_field_address();
    drop(count);
    reset();
    two_at_once();
    set_level(count);
    library(words[0]);
    copy_text(words[0]);
    unrelated(malloc(sizeof *station));
    return by_name() + through_two() + by_index(count) + by_two_pointers(count) + walk() + calls_parse() + by_known()
        + either(count);
}
