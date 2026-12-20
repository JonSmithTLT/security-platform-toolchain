#include <measure.h>
#include <vendorsum.h>

#include <cstring>
#include <iostream>
#include <vector>

bool same_totals(const unsigned char *data, std::size_t size);

int main(int argc, char **argv) {
    const std::vector<unsigned char> data{1, 2, 3, 4};
    if (argc > 1 && !std::strcmp(argv[1], "overread")) {
        std::cout << "total " << measure::total(data.data(), data.size() + 1) << "\n";
        return 0;
    }
    std::cout << "program " << __VERSION__ << ", measure " << measure::compiler() << ", vendorsum "
              << vendor_compiler() << "\n";
    return measure::total(data.data(), data.size()) == 10 && same_totals(data.data(), data.size()) ? 0 : 1;
}
