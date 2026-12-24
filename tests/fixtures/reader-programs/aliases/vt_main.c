/* Synthetic fixture: every name and value is invented. */
#include "vt_types.h"
void vt_set_soft(vt_node_t *, uint32_t);
void vt_count_up(vt_node_ref);
uint32_t vt_hard(const vt_limits_t *);
void vt_add_kind(vt_stats_t *, uint16_t);
uint32_t vt_sum_history(const vt_node_t *);
void vd_set_flags(uint16_t);
void vt_set_word(vt_node_t *, uint32_t);
uint32_t vt_port(const vt_node_t *);
void vt_set_host(union vt_addr *, uint8_t);
uint32_t vt_upper_half(const vt_addr_t *);
uint32_t vt_seq_high(const vt_node_t *);
void vd_next_seq(void);
void vn_other_soft(void);
uint32_t vn_other_port(void);

vt_node_t vt_main = { .id = 21, .limits = { 8, 16 }, .stats = { .kind = 2 }, .local = { .word = 0x1f900a01 } };
vt_node_t vt_other = { .id = 22 };

int main(int argc, char **argv)
{
    uint32_t sum = 0;
    (void)argv;
    vt_set_soft(&vt_main, argc);
    vt_count_up(&vt_main);
    sum += vt_hard(&vt_main.limits);
    vt_add_kind(&vt_main.stats, argc);
    sum += vt_sum_history(&vt_main);
    vd_set_flags(argc);
    vt_set_word(&vt_main, argc);
    sum += vt_port(&vt_main);
    vt_set_host(&vt_main.remote, argc);
    sum += vt_upper_half(&vt_main.remote);
    sum += vt_seq_high(&vt_main);
    vd_next_seq();
    vn_other_soft();
    sum += vn_other_port();
    return (int)sum;
}
