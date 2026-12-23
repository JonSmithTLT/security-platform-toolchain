/* Synthetic fixture: every name and value is invented. One function for each way to reach a field. */
#include <stdlib.h>
#include <string.h>

struct limit { int low; int high; };
struct plant {
    char name[16];
    struct limit limits[4];
    int mode;
    struct plant *next;
    void (*notify)(int);
    int grid[3][5];
    unsigned ready : 1, level : 3, count : 12;
    union { int number; unsigned char bytes[4]; } raw;
};
struct slot { int id; struct limit pairs[100]; };

struct plant main_plant = {"north", {{1, 2}}, 3};
struct plant spare[2];
struct plant copy;
struct plant *current;
struct { int kind; struct plant *owner; } holder = {1, &main_plant};
struct slot slots[5000];

void by_name(void) { main_plant.mode = 5; main_plant.limits[2].high++; }
void by_parameter(struct plant *p) { p->mode = 6; }
void calls_by_parameter(void) { by_parameter(&main_plant); by_parameter(&copy); }
void nobody_calls(struct plant *p) { p->limits[1].low = 4; }
void field_address(struct limit *p) { p->high = 1; }
void calls_field_address(void) { field_address(&main_plant.limits[3]); }
void select_current(int i) { current = &spare[i]; }
void by_current(void) { current->mode = 7; }
void by_holder(void) { holder.owner->limits[1].low = 9; }
void link_next(void) { main_plant.next = &spare[1]; }
void by_next(void) { main_plant.next->mode = 8; }
struct plant *getter(void) { return &copy; }
void by_getter(void) { getter()->next = 0; }
void either(int x) { struct plant *p = x ? &main_plant : &copy; p->grid[0][2] = 2; }
void two_indexes(int i, int j) { main_plant.grid[i][j] = 4; }
void walk(void) { for (struct limit *p = main_plant.limits; p < main_plant.limits + 4; p++) p->low = 0; }
void library(void) { memset(&copy, 0, 24); }
void bits(void) { main_plant.level = 2; }
int read_bits(void) { return main_plant.count; }
void turn_bit(void) { main_plant.ready ^= 1; }
int member(void) { return main_plant.raw.number; }
void late_slot(int i) { slots[7].id = 1; slots[i].pairs[i].high = 2; }
void heap(void) { struct plant *p = malloc(sizeof *p); p->mode = 1; free(p); }

int main(int argc, char **argv)
{
    (void)argv;
    by_name(); calls_by_parameter(); calls_field_address(); select_current(argc & 1); by_current(); by_holder();
    link_next(); by_next(); by_getter(); either(argc); two_indexes(argc, 1); walk(); library(); bits(); turn_bit();
    late_slot(argc); heap();
    return read_bits() + member();
}
