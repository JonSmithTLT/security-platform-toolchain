#include <measure.h>
#include <vendorsum.h>

bool same_totals(const unsigned char *data, std::size_t size) {
    return measure::total(data, size) == vendor_total(data, size);
}
