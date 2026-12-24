/* Shared by every program of the trace fixture. */
#ifndef TB_H
#define TB_H

/* Functions on a traced path keep their own symbol at -O2 too. Small helpers may be inlined. */
#define TB_SPINE __attribute__((noinline, noclone))

/* Text the build decodes from fixture.json. It is never stored as plain text in the repository. */
#include "trace_seeds.h"

#endif
