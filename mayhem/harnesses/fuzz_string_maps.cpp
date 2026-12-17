// Differential op-stream fuzzer: emhash5..9 and emilib/emilib1m/emilib2/3/4 HashMap with
// non-trivially-copyable std::string keys and values vs std::unordered_map. Reaches the element
// construct/destroy, copy ctor/assignment, rebuild and clear/destructor paths that the upstream
// int->int harnesses skip. Byte 0 selects the container.
#include "fuzz_ops.hpp"

#include "emhash/hash_table5.hpp"
#include "emhash/hash_table6.hpp"
#include "emhash/hash_table7.hpp"
#include "emhash/hash_table8.hpp"
#include "emhash/hash_table9.hpp"
#include "emilib/emihmap1.hpp"
#include "emilib/emihmap1m.hpp"
#include "emilib/emihmap2.hpp"
#include "emilib/emihmap3.hpp"
#include "emilib/emihmap4.hpp"

using S = std::string;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    FuzzedDataProvider p(data, size);
    switch (p.ConsumeIntegralInRange<int>(0, 10)) {
    case 0: fz::fuzz_map<emhash5::HashMap<S, S>, S, S>(p); break;
    case 1: fz::fuzz_map<emhash6::HashMap<S, S>, S, S>(p); break;
    case 2: fz::fuzz_map<emhash7::HashMap<S, S>, S, S>(p); break;
    case 3: fz::fuzz_map<emhash8::HashMap<S, S>, S, S>(p); break;
    case 4: fz::fuzz_map<emhash9::HashMap<S, S>, S, S>(p); break;
    case 5: fz::fuzz_map<emilib::HashMap<S, S>, S, S>(p); break;
    case 6: fz::fuzz_map<emilib1m::HashMap<S, S>, S, S>(p); break;
    case 7: fz::fuzz_map<emilib2::HashMap<S, S>, S, S>(p); break;
    case 8: fz::fuzz_map<emilib3::HashMap<S, S>, S, S>(p); break;
    case 9: fz::fuzz_map<emilib4::HashMap<S, S>, S, S>(p); break;
    default: fz::fuzz_map<emhash8::HashMap<int, S>, int, S>(p); break;
    }
    return 0;
}
