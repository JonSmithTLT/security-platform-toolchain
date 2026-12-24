/* Synthetic fixture: every name and value is invented.
 * vp_ = through a pointer, vd_ = direct use of vf_main, vn_ = a trap: not an access to vf_main, except the row in key.json. */
#include "vf_types.h"
#define K __attribute__((noinline, noclone, noipa, used))

/* pointer to the whole struct */
K void vp_set_state(struct vf_router *r, uint32_t s) { r->state = s; }
K void vp_add_drops(struct vf_router *r, uint32_t n) { r->drops += n; }
K uint32_t vp_version_errors(const struct vf_router *r) { return r->version ^ r->errors; }
K uint32_t vp_down_vlan(const struct vf_router *r) { return r->downlink.vlan; }

/* pointer to a nested struct */
K void vp_link_prio(struct vf_link *l, uint8_t p) { l->prio = p; }
K void vp_link_account(struct vf_link *l, uint32_t n) { l->bytes_in += n; l->win.hi = n; }
K uint32_t vp_win_step(const struct vf_window *w) { return w->step; }
K void vp_timer_fire(struct vf_timer *t) { t->fired++; }
K void vp_move_prio(const struct vf_router *r, struct vf_link *l) { l->prio = r->uplink.prio; }

/* struct copies */
K void vp_copy_uplink(const struct vf_router *r, struct vf_link *out) { *out = r->uplink; }
K void vp_copy_router(struct vf_router *d, const struct vf_router *s) { *d = *s; }

/* bitfields */
K void vp_set_duplex(struct vf_router *r, unsigned v) { r->uplink.duplex = v; }
K uint32_t vp_get_speed(const struct vf_router *r) { return r->downlink.speed; }

/* two neighbours that GCC can store as one word */
K void vp_init_tick(struct vf_router *r) { r->tick.period = 1000; r->tick.fired = 3; }

/* loops and variable index */
K uint64_t vp_sum_lanes(const struct vf_router *r)
{
    uint64_t sum = 0;
    int i;
    for (i = 0; i < 6; i++)
        sum += r->lanes[i].bytes_in;
    return sum;
}
K void vp_clear_hits(struct vf_router *r)
{
    int i;
    for (i = 0; i < 32; i++)
        r->slots[i].hits = 0;
}
K uint32_t vp_slot_key(const struct vf_router *r, long i) { return r->slots[i].key; }

/* pointer known only at run time */
K void vp_set_current(struct vf_router *r) { vf_current = r; }
K uint64_t vp_cur_epoch(void) { return vf_current->epoch; }
K void vp_cur_period(uint32_t p) { vf_current->tick.period = p; }

/* pointer read from the struct itself */
K uint64_t vp_next_epoch(const struct vf_router *r) { return r->next->epoch; }

/* pointer from a getter */
K struct vf_router *vp_router(void) { return &vf_main; }
K void vp_clear_label(void) { vp_router()->label[0] = 0; }

/* helper that sees only a scalar pointer */
K void vp_bump(uint32_t *p) { *p += 1; }

/* direct uses of the global */
K uint32_t vd_get_errors(void) { return vf_main.errors; }
K void vd_set_up_vlan(uint16_t v) { vf_main.uplink.vlan = v; }
K void vd_bump_epoch(void) { vf_main.epoch++; }
K void vd_stamp_all(uint64_t now)
{
    int i;
    for (i = 0; i < 32; i++)
        vf_main.slots[i].stamp = now;
}

/* traps */
K uint32_t vn_meter_total(const struct vf_meter *m) { return m->total; }
K void vn_meter_rate(struct vf_meter *m, uint16_t v) { m->rate = v; }
K void vn_mix(struct vf_router *r, const struct vf_meter *m) { r->state = m->total; }
K void vn_spare_drops(void) { vf_spare.drops = 0; }
K void vn_loop_prio(void) { vf_loop.prio = 3; }
K void vn_own_fired(void) { vf_own.fired++; }
