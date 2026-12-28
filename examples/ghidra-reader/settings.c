/* A small program for the research tools. Its globals, field accesses and
   constants are written so that CI can compare each answer with this file.
   The reader never executes the compiled program. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

enum mode { MODE_IDLE = 3, MODE_BUSY = 7421 };

struct endpoint {
    uint16_t port;
    uint32_t timeout_ms;
};

struct settings {
    enum mode mode;
    struct endpoint primary;
    struct endpoint backup;
    struct endpoint peers[4];
};

struct job {
    uint32_t state;
    uint32_t owner;
};

struct settings settings = {
    .mode = MODE_BUSY,
    .primary = {8443, 1500},
    .backup = {9443, 91234},
    .peers = {{1001, 11}, {1002, 12}, {1003, 13}, {1004, 14}},
};
struct settings *active = &settings;

/* Straight from the global. */
__attribute__((noinline)) uint32_t read_backup(void) { return settings.backup.timeout_ms; }

/* Through a parameter of the type. */
__attribute__((noinline)) void raise_backup(struct settings *all) { all->backup.timeout_ms += 5; }

/* Through a pointer that is saved in another global. */
__attribute__((noinline)) void clear_backup(void) { active->backup.timeout_ms = 0; }

/* Through a pointer to the field alone. Only its caller says which field it is. */
__attribute__((noinline)) void store(uint32_t *place, uint32_t value) { *place = value; }

/* Another field with the same name. */
__attribute__((noinline)) uint32_t read_primary(void) { return settings.primary.timeout_ms; }

__attribute__((noinline)) void report(uint32_t code) { printf("settings: backup rejected with code %u\n", code); }

/* In new memory. malloc returns a pointer without a type, and only the C knows that it is a job. */
struct job *new_job(void) {
    struct job *job = malloc(sizeof *job);
    if (job != NULL) job->owner = 5;
    return job;
}

int main(void) {
    raise_backup(&settings);
    store(&settings.backup.timeout_ms, 60437);
    report(read_backup() + read_primary());
    clear_backup();
    return 0;
}
