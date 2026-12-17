// Differential op-stream fuzzer: every map family with a low-entropy hasher chosen by the input
// (attacker-controlled keys against a weak hash), which drives long collision chains, main-bucket
// kickout and the SIMD probe sequences (find_empty_slot/get_next_bucket). vs std::unordered_map.
#include "fuzz_ops.hpp"

#include "emhash/hash_table5.hpp"
#include "emhash/hash_table6.hpp"
#include "emhash/hash_table7.hpp"
#include "emhash/hash_table8.hpp"
#include "emhash/hash_table9.hpp"
#include "emilib/emihmap1.hpp"
#include "emilib/emihmap2.hpp"
#include "emilib/emihmap3.hpp"
#include "emilib/emihmap4.hpp"

// Kind 0: identity; 1: keys collapse to 16 buckets; 2: high bits only (low bits all zero);
// 3: shifted (multiples of 64 share a bucket).
template <int Kind> struct WeakHash {
    size_t operator()(int k) const {
        uint32_t u = static_cast<uint32_t>(k);
        switch (Kind) {
        case 0: return u;
        case 1: return u & 15u;
        case 2: return static_cast<size_t>(u) << 32;
        default: return u >> 6;
        }
    }
};

template <int Kind> static void fam(FuzzedDataProvider& p, int f) {
    using H = WeakHash<Kind>;
    switch (f) {
    case 0: fz::fuzz_map<emhash5::HashMap<int, int, H>, int, int>(p); break;
    case 1: fz::fuzz_map<emhash6::HashMap<int, int, H>, int, int>(p); break;
    case 2: fz::fuzz_map<emhash7::HashMap<int, int, H>, int, int>(p); break;
    case 3: fz::fuzz_map<emhash8::HashMap<int, int, H>, int, int>(p); break;
    case 4: fz::fuzz_map<emhash9::HashMap<int, int, H>, int, int>(p); break;
    case 5: fz::fuzz_map<emilib::HashMap<int, int, H>, int, int>(p); break;
    case 6: fz::fuzz_map<emilib2::HashMap<int, int, H>, int, int>(p); break;
    case 7: fz::fuzz_map<emilib3::HashMap<int, int, H>, int, int>(p); break;
    default: fz::fuzz_map<emilib4::HashMap<int, int, H>, int, int>(p); break;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    FuzzedDataProvider p(data, size);
    int f = p.ConsumeIntegralInRange<int>(0, 8);
    switch (p.ConsumeIntegralInRange<int>(0, 3)) {
    case 0: fam<0>(p, f); break;
    case 1: fam<1>(p, f); break;
    case 2: fam<2>(p, f); break;
    default: fam<3>(p, f); break;
    }
    return 0;
}
