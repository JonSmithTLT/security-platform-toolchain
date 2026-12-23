/* Synthetic fixture: every name and value is invented. Fields reached through typedefs and unions. */
#ifndef VT_TYPES_H
#define VT_TYPES_H
#include <stdint.h>

struct vt_limits { uint32_t soft; uint32_t hard; };
typedef struct vt_limits vt_limits_t;          /* a struct with a tag, behind a typedef */
typedef struct { uint16_t kind; uint16_t flags; uint32_t count; } vt_stats_t;  /* a struct with no tag */
typedef vt_stats_t vt_stats_alias_t;           /* a typedef of a typedef */

union vt_addr {
    uint32_t word;
    uint16_t half[2];
    struct vt_parts { uint8_t net; uint8_t host; uint16_t port; } parts;
};
typedef union vt_addr vt_addr_t;               /* a union behind a typedef */

struct vt_node {
    uint32_t id;
    vt_limits_t limits;
    vt_stats_alias_t stats;
    union vt_addr local;
    vt_addr_t remote;
    union { uint64_t all; struct { uint32_t low; uint32_t high; } words; } seq;  /* two types with no name */
    vt_limits_t history[4];
};
typedef struct vt_node vt_node_t;
typedef vt_node_t *vt_node_ref;                /* the pointer itself is behind a typedef */

extern vt_node_t vt_main;                      /* the instance every query is about */
extern vt_node_t vt_other;                     /* a second instance of the same type */
#endif
