/* Synthetic fixture: every name and value is invented. */
#include "vf_types.h"
void vp_set_state(struct vf_router *, uint32_t); void vp_add_drops(struct vf_router *, uint32_t);
uint32_t vp_version_errors(const struct vf_router *); uint32_t vp_down_vlan(const struct vf_router *);
void vp_link_prio(struct vf_link *, uint8_t); void vp_link_account(struct vf_link *, uint32_t);
uint32_t vp_win_step(const struct vf_window *); void vp_timer_fire(struct vf_timer *);
void vp_move_prio(const struct vf_router *, struct vf_link *);
void vp_copy_uplink(const struct vf_router *, struct vf_link *); void vp_copy_router(struct vf_router *, const struct vf_router *);
void vp_set_duplex(struct vf_router *, unsigned); uint32_t vp_get_speed(const struct vf_router *);
void vp_init_tick(struct vf_router *); uint64_t vp_sum_lanes(const struct vf_router *); void vp_clear_hits(struct vf_router *);
uint32_t vp_slot_key(const struct vf_router *, long); void vp_set_current(struct vf_router *); uint64_t vp_cur_epoch(void);
void vp_cur_period(uint32_t); uint64_t vp_next_epoch(const struct vf_router *); void vp_clear_label(void); void vp_bump(uint32_t *);
uint32_t vd_get_errors(void); void vd_set_up_vlan(uint16_t); void vd_bump_epoch(void); void vd_stamp_all(uint64_t);
uint32_t vn_meter_total(const struct vf_meter *); void vn_meter_rate(struct vf_meter *, uint16_t);
void vn_mix(struct vf_router *, const struct vf_meter *); void vn_spare_drops(void); void vn_loop_prio(void); void vn_own_fired(void);

int main(int argc, char **argv)
{
    static struct vf_link keep;
    uint64_t sum = 0;
    (void)argv;
    vf_main.next = &vf_main;
    vp_set_state(&vf_main, argc); vp_add_drops(&vf_main, argc); sum += vp_version_errors(&vf_main); sum += vp_down_vlan(&vf_main);
    vp_link_prio(&vf_main.downlink, argc); vp_link_account(&vf_main.downlink, argc); sum += vp_win_step(&vf_main.uplink.win);
    vp_timer_fire(&vf_main.tick); vp_move_prio(&vf_main, &vf_main.downlink);
    vp_copy_uplink(&vf_main, &keep); vp_copy_router(&vf_spare, &vf_main);
    vp_set_duplex(&vf_main, argc); sum += vp_get_speed(&vf_main); vp_init_tick(&vf_main);
    sum += vp_sum_lanes(&vf_main); vp_clear_hits(&vf_main); sum += vp_slot_key(&vf_main, argc);
    vp_set_current(&vf_main); sum += vp_cur_epoch(); vp_cur_period(argc); sum += vp_next_epoch(&vf_main); vp_clear_label();
    vp_bump(&vf_main.errors);
    sum += vd_get_errors(); vd_set_up_vlan(argc); vd_bump_epoch(); vd_stamp_all(argc);
    sum += vn_meter_total(&vf_gauge); vn_meter_rate(&vf_gauge, argc); vn_mix(&vf_main, &vf_gauge);
    vn_spare_drops(); vn_loop_prio(); vn_own_fired();
    return (int)(sum + keep.peer_id);
}
