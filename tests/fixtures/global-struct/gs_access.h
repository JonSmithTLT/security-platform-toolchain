/* Synthetic fixture: every name and value is invented. */
#ifndef GS_ACCESS_H
#define GS_ACCESS_H

#include <stddef.h>
#include "gs_config.h"

extern struct gs_big_config *gs_active;

/* Direct access to the named global. */
uint32_t gs_read_magic(void);
void gs_set_mtu(uint16_t mtu);
void gs_bump_version(void);
int gs_endpoint_ports(void);
void gs_set_secure(int on);
void gs_toggle_channel(void);
const char *gs_banner(void);
int gs_call_hook(int x);
uint32_t gs_tail(void);
void gs_set_epoch(uint32_t epoch);
uint32_t gs_bind_v4(void);
void gs_set_scope(uint32_t scope);
int64_t gs_channel_limits(void);
uint32_t gs_sub_ids(void);
void gs_mod_mark(const char *status);
uint32_t gs_mod_generation(void);

/* Through a pointer to the whole struct, passed as a parameter. */
void gs_apply(struct gs_big_config *c, uint16_t port);
uint32_t gs_checksum(const struct gs_big_config *c);

/* Through a module-level pointer. */
uint32_t gs_active_timeout(void);
void gs_active_set_quota(unsigned quota);
void gs_active_clear_name(void);

/* Through a getter. */
struct gs_big_config *gs_cfg(void);
unsigned gs_peer_retries(void);
void gs_set_rule_mask(uint64_t mask);

/* Through a helper that takes a field address. */
void gs_add_u32(uint32_t *field, uint32_t delta);
void gs_fill(char *field, size_t length, char c);
void gs_tune(void);

/* Indexed access in a loop. */
int32_t gs_rule_weight_sum(void);
void gs_reset_levels(enum gs_level level);
gs_hook_fn gs_lookup(uint16_t code);
unsigned gs_peer_ports(const struct gs_big_config *c);

#endif
