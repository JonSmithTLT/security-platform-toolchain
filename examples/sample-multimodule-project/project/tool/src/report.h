#ifndef REPORT_H
#define REPORT_H

#include <stdio.h>

/* Packs the samples given as text and reports the size. Returns an exit code. */
int report(int count, char **values, FILE *out);

#endif
