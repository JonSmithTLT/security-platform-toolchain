/* Synthetic fixture: every name and value is invented.
 *
 * Every function here is listed in access_key.json with the fields it reads, writes or takes
 * the address of. Keep the two in step. noipa keeps each access in its own function at -O2.
 */
#include "gs_access.h"

#define GS_KEEP __attribute__((noinline, noclone, noipa, used))

struct gs_module_state g_mod;
struct gs_big_config *gs_active = &g_cfg;

/* Direct access to the named global. */
GS_KEEP uint32_t gs_read_magic(void) { return g_cfg.magic; }

GS_KEEP void gs_set_mtu(uint16_t mtu) { g_cfg.net.mtu = mtu; }

GS_KEEP void gs_bump_version(void) { g_cfg.version++; }

GS_KEEP int gs_endpoint_ports(void) { return g_cfg.net.primary.port + g_cfg.net.backup.port; }

GS_KEEP void gs_set_secure(int on) { g_cfg.net.primary.secure = on & 1; }

GS_KEEP void gs_toggle_channel(void) { g_cfg.channels[5].enabled ^= 1; }

GS_KEEP const char *gs_banner(void) { return g_cfg.banner; }

GS_KEEP int gs_call_hook(int x)
{
    gs_hook_fn fn = g_cfg.hooks[2];
    return fn ? fn(x) : x;
}

GS_KEEP uint32_t gs_tail(void) { return g_cfg.tail_marker; }

GS_KEEP void gs_set_epoch(uint32_t epoch) { g_cfg.maint_epoch = epoch; }

GS_KEEP uint32_t gs_bind_v4(void) { return g_cfg.net.bind_addr.v4; }

GS_KEEP void gs_set_scope(uint32_t scope) { g_cfg.net.bind_addr.hdr.scope = scope; }

GS_KEEP int64_t gs_channel_limits(void)
{
    return g_cfg.channels[7].limits.lo64 + g_cfg.channels[7].limits.lo8;
}

GS_KEEP uint32_t gs_sub_ids(void)
{
    uint32_t id = g_cfg.sub_03.id;
    g_cfg.sub_17.id = id + 1;
    return id;
}

GS_KEEP void gs_mod_mark(const char *status)
{
    g_mod.dirty = 1;
    g_mod.phase = 3;
    g_mod.status = status;
    g_mod.counters[2]++;
}

GS_KEEP uint32_t gs_mod_generation(void) { return g_mod.generation; }

/* Through a pointer to the whole struct, passed as a parameter. */
GS_KEEP void gs_apply(struct gs_big_config *c, uint16_t port)
{
    c->net.backup.port = port;
    c->net.backup.timeout_ms += 250;
    c->channels[9].mode = 2;
    if (c->flags & 1u)
        c->rules[3].prio = 9;
}

GS_KEEP uint32_t gs_checksum(const struct gs_big_config *c)
{
    return c->magic ^ c->net.peers[2].port ^ c->rules[100].id;
}

/* Through a module-level pointer. */
GS_KEEP uint32_t gs_active_timeout(void) { return gs_active->net.primary.timeout_ms; }

GS_KEEP void gs_active_set_quota(unsigned quota) { gs_active->channels[1].quota = quota; }

GS_KEEP void gs_active_clear_name(void) { gs_active->names[3] = 0; }

/* Through a getter. */
GS_KEEP struct gs_big_config *gs_cfg(void) { return &g_cfg; }

GS_KEEP unsigned gs_peer_retries(void) { return gs_cfg()->net.peers[4].retries; }

GS_KEEP void gs_set_rule_mask(uint64_t mask) { gs_cfg()->rules[200].mask = mask; }

/* Through a helper that takes a field address. */
GS_KEEP void gs_add_u32(uint32_t *field, uint32_t delta) { *field += delta; }

GS_KEEP void gs_fill(char *field, size_t length, char c)
{
    size_t i;
    for (i = 0; i + 1 < length; i++)
        field[i] = c;
    field[length - 1] = 0;
}

GS_KEEP void gs_tune(void)
{
    gs_add_u32(&g_cfg.net.primary.timeout_ms, 5);
    gs_add_u32(&g_cfg.rules[17].id, 1);
    gs_add_u32(&g_mod.generation, 1);
    gs_fill(g_cfg.net.backup.host, sizeof g_cfg.net.backup.host, 'x');
}

/* Indexed access in a loop. */
GS_KEEP int32_t gs_rule_weight_sum(void)
{
    int32_t sum = 0;
    int i;
    for (i = 0; i < GS_RULES; i++)
        sum += g_cfg.rules[i].weight;
    return sum;
}

GS_KEEP void gs_reset_levels(enum gs_level level)
{
    int i;
    for (i = 0; i < GS_CHANNELS; i++)
        g_cfg.channels[i].level = level;
}

GS_KEEP gs_hook_fn gs_lookup(uint16_t code)
{
    int i;
    for (i = 0; i < GS_CMDS; i++)
        if (gs_cmds[i].code == code)
            return gs_cmds[i].fn;
    return 0;
}

GS_KEEP unsigned gs_peer_ports(const struct gs_big_config *c)
{
    unsigned sum = 0;
    int i;
    for (i = 0; i < GS_PEERS; i++)
        sum += c->net.peers[i].port;
    return sum;
}
