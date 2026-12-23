/* Synthetic fixture: every name and value is invented.
 * vt_ = through a pointer, vd_ = direct use of vt_main, vn_ = a trap: not an access to vt_main. */
#include "vt_types.h"
#define K __attribute__((noinline, noclone, noipa, used))

/* typedefs */
K void vt_set_soft(vt_node_t *n, uint32_t v) { n->limits.soft = v; }
K void vt_count_up(vt_node_ref n) { n->stats.count++; }
K uint32_t vt_hard(const vt_limits_t *l) { return l->hard; }
K void vt_add_kind(vt_stats_t *s, uint16_t v) { s->kind += v; }
K uint32_t vt_sum_history(const vt_node_t *n)
{
    uint32_t sum = 0;
    int i;
    for (i = 0; i < 4; i++)
        sum += n->history[i].soft;
    return sum;
}
K void vd_set_flags(uint16_t v) { vt_main.stats.flags = v; }

/* unions */
K void vt_set_word(vt_node_t *n, uint32_t v) { n->local.word = v; }
K uint32_t vt_port(const vt_node_t *n) { return n->local.parts.port; }
K void vt_set_host(union vt_addr *a, uint8_t v) { a->parts.host = v; }
K uint32_t vt_upper_half(const vt_addr_t *a) { return a->half[1]; }
K uint32_t vt_seq_high(const vt_node_t *n) { return n->seq.words.high; }
K void vd_next_seq(void) { vt_main.seq.all++; }

/* traps */
K void vn_other_soft(void) { vt_other.limits.soft = 0; }
K uint32_t vn_other_port(void) { return vt_other.local.parts.port; }
