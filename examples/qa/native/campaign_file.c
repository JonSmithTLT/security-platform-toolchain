/*
 * File-input entry point for the planted-bug campaign target (see campaign_bugs.h),
 * for AFL++ (@@), replay and triage reproduction. Only this build has the LOP hang.
 */
#include <stdio.h>

#define SPT_WITH_HANG 1
#include "campaign_bugs.h"

int main(int argc, char **argv) {
    if (argc < 2) {
        return 2;
    }
    FILE *fh = fopen(argv[1], "rb");
    if (!fh) {
        return 2;
    }
    uint8_t buf[4096];
    size_t n = fread(buf, 1, sizeof(buf), fh);
    fclose(fh);
    spt_campaign_one_input(buf, n);
    return 0;
}
