// Differential op-stream fuzzer for emilib::HashMap from emihmap1d.hpp (it shares the
// emilib::HashMap name with emihmap1.hpp, so it needs its own translation unit), with int and
// std::string keys/values, vs std::unordered_map.
#include "fuzz_ops.hpp"

#include "emilib/emihmap1d.hpp"

using S = std::string;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    FuzzedDataProvider p(data, size);
    switch (p.ConsumeIntegralInRange<int>(0, 2)) {
    case 0: fz::fuzz_map<emilib::HashMap<int, int>, int, int>(p); break;
    case 1: fz::fuzz_map<emilib::HashMap<S, S>, S, S>(p); break;
    default: fz::fuzz_map<emilib::HashMap<uint16_t, S>, uint16_t, S>(p); break;
    }
    return 0;
}
