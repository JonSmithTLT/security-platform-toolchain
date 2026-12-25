/* Synthetic fixture: every name and value is invented. */
#include "vf_types.h"
struct vf_router vf_main = { .version = 7, .state = 1, .uplink = { .peer_id = 11, .alias = "up" },
                             .downlink = { .peer_id = 12, .alias = "down" }, .label = "router" };
struct vf_router vf_spare = { .version = 8 };
struct vf_router *vf_current;
struct vf_link vf_loop = { .peer_id = 99, .alias = "loop" };
struct vf_timer vf_own = { .period = 5 };
struct vf_meter vf_gauge = { .rate = 3, .total = 4 };
