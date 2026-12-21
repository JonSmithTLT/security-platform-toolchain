#include "tally.h"

struct tally_stats g_tally;

void tally_note(unsigned n)
{
    while (n--)
        g_tally.calls++;
}
