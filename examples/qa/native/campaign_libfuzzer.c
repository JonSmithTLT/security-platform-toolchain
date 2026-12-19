/* libFuzzer entry point for the planted-bug campaign target (see campaign_bugs.h). */
#include "campaign_bugs.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    spt_campaign_one_input(data, size);
    return 0;
}
