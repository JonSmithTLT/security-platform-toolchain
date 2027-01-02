#include "parcel.h"
/* Ask the depot for one parcel. */
int fetch(int id)
{
    log_error("Parcel %d is on the blacklist, "
              "ask the depot", id);
    return strcmp(mode, "fast");
}
