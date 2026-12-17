// Differential op-stream fuzzer: emhash2/3/4/8::HashSet and emilib2/emilib3::HashSet (SIMD,
// tombstones) with int and std::string keys vs std::unordered_set. Byte 0 selects the container.
#include "fuzz_ops.hpp"

#include "emhash/hash_set2.hpp"
#include "emhash/hash_set3.hpp"
#include "emhash/hash_set4.hpp"
#include "emhash/hash_set8.hpp"
#include "emilib/emihset2.hpp"
#include "emilib/emihset3.hpp"

using S = std::string;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    FuzzedDataProvider p(data, size);
    switch (p.ConsumeIntegralInRange<int>(0, 11)) {
    case 0: fz::fuzz_set<emhash2::HashSet<int>, int>(p); break;
    case 1: fz::fuzz_set<emhash3::HashSet<int>, int>(p); break;
    case 2: fz::fuzz_set<emhash4::HashSet<int>, int>(p); break;
    case 3: fz::fuzz_set<emhash8::HashSet<int>, int>(p); break;
    case 4: fz::fuzz_set<emilib2::HashSet<int>, int>(p); break;
    case 5: fz::fuzz_set<emilib3::HashSet<int>, int>(p); break;
    case 6: fz::fuzz_set<emhash2::HashSet<S>, S>(p); break;
    case 7: fz::fuzz_set<emhash3::HashSet<S>, S>(p); break;
    case 8: fz::fuzz_set<emhash4::HashSet<S>, S>(p); break;
    case 9: fz::fuzz_set<emhash8::HashSet<S>, S>(p); break;
    case 10: fz::fuzz_set<emilib2::HashSet<S>, S>(p); break;
    default: fz::fuzz_set<emilib3::HashSet<S>, S>(p); break;
    }
    return 0;
}
