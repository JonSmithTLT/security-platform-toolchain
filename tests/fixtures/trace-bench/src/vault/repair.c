/* Index repair for stores written by older versions. Nothing in relayd calls it. */
#include "tb.h"
#include "vault.h"

int vault_repair_index(struct vault *v)
{
    unsigned fixed = 0;

    for (unsigned i = 0; i < v->count; i++) {
        if (v->slots[i].used && v->slots[i].magic != VAULT_SLOT_MAGIC) {
            v->slots[i].magic = VAULT_SLOT_MAGIC;
            fixed++;
        }
    }
    if (fixed != 0) {
        vault_log("%s", TB_SEED_S5);
    }
    return (int)fixed;
}
