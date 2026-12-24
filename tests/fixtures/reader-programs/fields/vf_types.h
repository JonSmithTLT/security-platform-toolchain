/* Synthetic fixture: every name and value is invented. */
#ifndef VF_TYPES_H
#define VF_TYPES_H
#include <stddef.h>
#include <stdint.h>

struct vf_window { uint32_t lo; uint32_t hi; uint16_t step; uint8_t mode; uint8_t spare; };

struct vf_link {
    uint32_t peer_id;
    uint16_t vlan;
    uint8_t up : 1;
    uint8_t duplex : 2;
    uint8_t speed : 5;
    uint8_t prio;
    struct vf_window win;
    uint64_t bytes_in;
    uint64_t bytes_out;
    const char *alias;
};

struct vf_timer { uint64_t deadline; uint32_t period; uint32_t fired; };

struct vf_slot { uint32_t key; uint32_t hits; uint64_t stamp; struct vf_timer timer; };

struct vf_router {
    uint32_t version;
    uint32_t state;
    struct vf_link uplink;
    struct vf_link downlink;
    struct vf_link lanes[6];
    struct vf_slot slots[32];
    struct vf_timer tick;
    uint32_t drops;
    uint32_t errors;
    char label[24];
    struct vf_router *next;
    uint64_t epoch;
};

/* Unrelated struct. rate and total sit at the offsets of vf_router.downlink.vlan and vf_router.drops. */
struct vf_meter {
    char head[offsetof(struct vf_router, downlink) + offsetof(struct vf_link, vlan)];
    uint16_t rate;
    char body[offsetof(struct vf_router, drops) - offsetof(struct vf_router, downlink) - offsetof(struct vf_link, vlan) - 2];
    uint32_t total;
    uint32_t peak;
};

extern struct vf_router vf_main;      /* the instance every query is about */
extern struct vf_router vf_spare;     /* a second instance of the same type */
extern struct vf_router *vf_current;  /* .bss, set at run time only */
extern struct vf_link vf_loop;        /* a link outside any router */
extern struct vf_timer vf_own;        /* a timer outside any router */
extern struct vf_meter vf_gauge;
#endif
