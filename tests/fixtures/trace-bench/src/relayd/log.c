/* One line per event on standard error. */
#include <stdarg.h>
#include <stdio.h>

#include "relayd.h"

static const char *const level_names[] = {"info", "warn", "error"};

void log_event(enum log_level level, const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    fprintf(stderr, "[%s] ", level_names[level]);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}
