/* Synthetic fixture: every name and value is invented. */
#include <stdio.h>
#include "gs_access.h"

int main(int argc, char **argv)
{
    gs_hook_fn fn;
    uint32_t sum = gs_read_magic();

    gs_set_mtu((uint16_t)(1400 + argc));
    gs_bump_version();
    sum += (uint32_t)gs_endpoint_ports();
    gs_set_secure(argc & 1);
    gs_toggle_channel();
    sum += (uint32_t)gs_call_hook(argc);
    sum += gs_tail();
    gs_set_epoch(sum);
    sum += gs_bind_v4();
    gs_set_scope(sum);
    sum += (uint32_t)gs_channel_limits();
    sum += gs_sub_ids();
    gs_mod_mark(argc > 1 ? argv[1] : "idle");
    sum += gs_mod_generation();

    gs_apply(&g_cfg, (uint16_t)(8000 + argc));
    sum += gs_checksum(&g_cfg);
    sum += gs_active_timeout();
    gs_active_set_quota(sum & 0xffffu);
    gs_active_clear_name();
    sum += gs_peer_retries();
    gs_set_rule_mask(sum);
    gs_tune();

    sum += (uint32_t)gs_rule_weight_sum();
    gs_reset_levels(GS_LEVEL_MID);
    fn = gs_lookup((uint16_t)argc);
    if (fn)
        sum += (uint32_t)fn(argc);
    sum += gs_peer_ports(&g_cfg);

    puts(gs_banner());
    printf("%u\n", sum);
    return 0;
}
