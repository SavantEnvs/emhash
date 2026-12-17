// Op-stream fuzzer for emlru_size::lru_cache (size-bounded eviction) and emlru_time::lru_cache
// (TTL eviction) with int and std::string values. Eviction makes an exact std:: oracle impossible,
// so it asserts the caches' documented invariants (tests/unit/test_lru.cpp): a just-inserted key is
// found with its value, an erased key is gone, iteration visits exactly size() entries,
// find/contains/try_get agree, the size-bounded cache stays within max(4*max_bucket, bucket_count()), and copies keep
// the entries.
//
// emlru_time reads the wall clock (steady_clock, in ms) unless EMHASH_LRU_TIME is defined, which
// would make expiry depend on how fast an execution runs. The harness instead drives a fake
// clock, g_fuzz_now_ms, reset per input and advanced only by op 12, so expiry is reachable and
// every input replays identically. EMHASH_LRU_TIME is defined only around lru_time.hpp: in
// lru_size.hpp it would switch next_orderid() to the real clock.
#include <fuzzer/FuzzedDataProvider.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <string>

#include "emhash/lru_size.hpp"

static uint32_t g_fuzz_now_ms;
// `(g_fuzz_now_ms + 1) > 0` is true in #if (unknown identifiers are 0), so nowts() returns this.
#define EMHASH_LRU_TIME (g_fuzz_now_ms + 1)
#include "emhash/lru_time.hpp"
#undef EMHASH_LRU_TIME

static int gen_key(FuzzedDataProvider& p) { return p.ConsumeIntegralInRange<int>(-32, 300); }
template <class V> static V gen_val(FuzzedDataProvider& p);
template <> int gen_val<int>(FuzzedDataProvider& p) { return p.ConsumeIntegral<int>(); }
template <> std::string gen_val<std::string>(FuzzedDataProvider& p) {
    return p.ConsumeBytesAsString(p.ConsumeIntegralInRange<size_t>(0, 32));
}

template <class C> static void check_iter(const C& c) {
    size_t n = 0;
    for (auto it = c.cbegin(); it != c.cend(); ++it) ++n;
    assert(n == c.size());
}

template <class C, class V> static void fuzz_lru(FuzzedDataProvider& p, bool sized) {
    uint32_t bucket = p.ConsumeIntegralInRange<uint32_t>(1, 64);
    uint32_t max_bucket = p.ConsumeIntegralInRange<uint32_t>(8, 256);
    C c(bucket, max_bucket);
    for (int i = 0; i < 4096 && p.remaining_bytes() > 0; ++i) {
        switch (p.ConsumeIntegralInRange<int>(0, 12)) {
        case 0: case 1: case 2: {
            int k = gen_key(p); V v = gen_val<V>(p);
            auto r = c.insert(k, v);
            assert(r.first != c.end());
            if (r.second) assert(r.first->second == v);
            break;
        }
        case 3: {
            int k = gen_key(p); V v = gen_val<V>(p);
            c[k] = v;
            auto it = c.find(k);
            assert(it != c.end() && it->second == v);
            break;
        }
        case 4: case 5: {
            int k = gen_key(p);
            c.erase(k);
            assert(!c.contains(k));
            break;
        }
        case 6: {
            int k = gen_key(p);
            auto it = c.find(k);
            V v{};
            bool got = c.try_get(k, v);
            assert(got == (it != c.end()));
            assert(c.contains(k) == got);
            assert(c.count(k) == (got ? 1u : 0u));
            if (got) assert(it->second == v);
            break;
        }
        case 7: {
            int k = gen_key(p);
            auto it = c.find(k);
            if (it != c.end()) {
                c.erase(it);
                assert(!c.contains(k));
            }
            break;
        }
        case 8:
            c.clear();
            assert(c.empty());
            break;
        case 9: {
            C cp(c);
            assert(cp.size() == c.size());
            check_iter(cp);
            C as(4);
            as.insert(gen_key(p), gen_val<V>(p));
            as = c;
            assert(as.size() == c.size());
            break;
        }
        case 10: {
            size_t n = c.size();
            C mv(std::move(c));
            assert(mv.size() == n);
            c = std::move(mv);
            assert(c.size() == n);
            break;
        }
        case 11:
            check_iter(c);
            break;
        default:
            // Advance the fake clock; emlru_time entries expire 5 ms after their last write.
            g_fuzz_now_ms += p.ConsumeIntegralInRange<uint32_t>(0, 8);
            break;
        }
        // emlru_size evicts (remove_half) only when the table would have to grow past 2*max_bucket,
        // so a table pre-sized larger than that (bucket > max_bucket) fills to its own capacity.
        if (sized) assert(c.size() <= std::max<size_t>(4u * max_bucket, c.bucket_count()));
    }
    check_iter(c);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    FuzzedDataProvider p(data, size);
    g_fuzz_now_ms = 1000;
    switch (p.ConsumeIntegralInRange<int>(0, 3)) {
    case 0: fuzz_lru<emlru_size::lru_cache<int, int>, int>(p, true); break;
    case 1: fuzz_lru<emlru_size::lru_cache<int, std::string>, std::string>(p, true); break;
    case 2: fuzz_lru<emlru_time::lru_cache<int, int>, int>(p, false); break;
    default: fuzz_lru<emlru_time::lru_cache<int, std::string>, std::string>(p, false); break;
    }
    return 0;
}
