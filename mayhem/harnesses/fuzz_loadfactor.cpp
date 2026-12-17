// Differential op-stream fuzzer for the sizing paths of emhash5..9::HashMap: fuzzed
// max_load_factor, small key types (uint8_t/uint16_t, where the key space saturates the table),
// reserve/rehash up to 1<<20, shrink_to_fit, and copies that keep being mutated / assigned after a
// load-factor change. Byte 0 selects map family and key type.
#include "fuzz_ops.hpp"

#include "emhash/hash_table5.hpp"
#include "emhash/hash_table6.hpp"
#include "emhash/hash_table7.hpp"
#include "emhash/hash_table8.hpp"
#include "emhash/hash_table9.hpp"

template <template <class, class, class...> class M> static void pick(FuzzedDataProvider& p, int kt) {
    constexpr size_t kBig = 1u << 20;
    switch (kt) {
    case 0: fz::fuzz_map<M<uint8_t, int>, uint8_t, int>(p, kBig); break;
    case 1: fz::fuzz_map<M<uint16_t, int>, uint16_t, int>(p, kBig); break;
    case 2: fz::fuzz_map<M<uint8_t, std::string>, uint8_t, std::string>(p, kBig); break;
    default: fz::fuzz_map<M<int, int>, int, int>(p, kBig); break;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    FuzzedDataProvider p(data, size);
    int fam = p.ConsumeIntegralInRange<int>(0, 4);
    int kt = p.ConsumeIntegralInRange<int>(0, 3);
    switch (fam) {
    case 0: pick<emhash5::HashMap>(p, kt); break;
    case 1: pick<emhash6::HashMap>(p, kt); break;
    case 2: pick<emhash7::HashMap>(p, kt); break;
    case 3: pick<emhash8::HashMap>(p, kt); break;
    default: pick<emhash9::HashMap>(p, kt); break;
    }
    return 0;
}
