/* libvault: a small fixed-size record store. */
#ifndef VAULT_H
#define VAULT_H

#include <stddef.h>
#include <stdint.h>

#define VAULT_SLOT_MAGIC 0x56534C54u
#define VAULT_KEY_SIZE 24
#define VAULT_VALUE_SIZE 64

#define VAULT_E_FULL 0x3B1
#define VAULT_E_KEY 0x3B2
#define VAULT_E_COMMIT 0x3B3

struct slot {
    char key[VAULT_KEY_SIZE];
    uint32_t magic;
    uint16_t crc;
    uint16_t used;
    uint8_t value[VAULT_VALUE_SIZE];
    size_t len;
};

struct vault {
    char name[32];
    unsigned capacity;
    unsigned count;
    unsigned generation;
    struct slot *slots;
};

struct vault *vault_open(const char *name, unsigned capacity);
int vault_put(struct vault *v, const char *key, const uint8_t *value, size_t len);
int vault_commit(struct vault *v);
void vault_close(struct vault *v);
int vault_compact(struct vault *v);
int vault_repair_index(struct vault *v);
void vault_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif
