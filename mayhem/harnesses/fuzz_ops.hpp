// mayhem/harnesses/fuzz_ops.hpp — shared differential op-stream drivers for the emhash containers.
//
// Each driver reads an operation stream from the fuzzer input and applies it both to the container
// under test and to a std:: reference container, asserting that they agree. Containers are only
// reached through their public API (the way an application feeding attacker-chosen keys/values
// would reach them). assert() is the oracle: never build with -DNDEBUG.
//
// Bounds (reserve/rehash sizes, copy size, op count) keep one input fast; they mirror the caps
// upstream's own tests/fuzz harnesses use. No state survives between inputs.
#pragma once

#include <fuzzer/FuzzedDataProvider.h>

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace fz {

constexpr int kMaxOps = 4096;
constexpr size_t kMaxCopy = 512;

// ---- value generators ---------------------------------------------------------------------
template <class T> struct Gen;

template <> struct Gen<int> {
    static int get(FuzzedDataProvider& p) {
        // Mostly small keys so inserts/erases/finds collide; sometimes the full range.
        if (p.ConsumeBool())
            return p.ConsumeIntegralInRange<int>(-64, 255);
        return p.ConsumeIntegral<int>();
    }
};
template <> struct Gen<uint8_t> {
    static uint8_t get(FuzzedDataProvider& p) { return p.ConsumeIntegral<uint8_t>(); }
};
template <> struct Gen<uint16_t> {
    static uint16_t get(FuzzedDataProvider& p) { return p.ConsumeIntegral<uint16_t>(); }
};
template <> struct Gen<std::string> {
    static std::string get(FuzzedDataProvider& p) {
        // Short strings (SSO) and longer heap-allocated ones.
        size_t n = p.ConsumeBool() ? p.ConsumeIntegralInRange<size_t>(0, 4) : p.ConsumeIntegralInRange<size_t>(0, 40);
        return p.ConsumeBytesAsString(n);
    }
};

inline float load_factor(FuzzedDataProvider& p) { return 0.2f + p.ConsumeIntegral<uint8_t>() * (0.79f / 255.0f); }

template <class T, class = void> struct has_rehash : std::false_type {};
template <class T> struct has_rehash<T, std::void_t<decltype(std::declval<T&>().rehash(size_t()))>> : std::true_type {};
template <class T, class = void> struct has_shrink : std::false_type {};
template <class T> struct has_shrink<T, std::void_t<decltype(std::declval<T&>().shrink_to_fit())>> : std::true_type {};

// ---- maps -----------------------------------------------------------------------------------
template <class MapT, class K, class V> void verify_map(const MapT& m, const std::unordered_map<K, V>& ref) {
    assert(m.size() == ref.size());
    size_t n = 0;
    for (auto it = m.begin(); it != m.end(); ++it) {
        ++n;
        auto r = ref.find(it->first);
        assert(r != ref.end());
        assert(it->second == r->second);
    }
    assert(n == ref.size());
    for (const auto& kv : ref) {
        auto it = m.find(kv.first);
        assert(it != m.end());
        assert(it->second == kv.second);
    }
}

// Runs an op stream on MapT (which must already be constructed) against std::unordered_map.
template <class MapT, class K, class V>
void run_map(FuzzedDataProvider& p, MapT& m, std::unordered_map<K, V>& ref, size_t max_reserve, int depth = 0) {
    for (int i = 0; i < kMaxOps && p.remaining_bytes() > 0; ++i) {
        switch (p.ConsumeIntegralInRange<int>(0, 21)) {
        case 0: case 1: {
            K k = Gen<K>::get(p); V v = Gen<V>::get(p);
            auto a = m.insert(std::make_pair(k, v));
            auto b = ref.insert(std::make_pair(k, v));
            assert(a.second == b.second);
            assert(a.first->second == b.first->second);
            break;
        }
        case 2: {
            K k = Gen<K>::get(p); V v = Gen<V>::get(p);
            auto a = m.emplace(k, v);
            auto b = ref.emplace(k, v);
            assert(a.second == b.second);
            break;
        }
        case 3: {
            K k = Gen<K>::get(p); V v = Gen<V>::get(p);
            K k2 = k; V v2 = v;
            auto a = m.insert_or_assign(std::move(k2), std::move(v2));
            auto b = ref.insert_or_assign(k, v);
            assert(a.second == b.second);
            assert(a.first->second == v);
            break;
        }
        case 4: {
            K k = Gen<K>::get(p); V v = Gen<V>::get(p);
            auto a = m.try_emplace(k, v);
            auto b = ref.try_emplace(k, v);
            assert(a.second == b.second);
            assert(a.first->second == b.first->second);
            break;
        }
        case 5: {
            K k = Gen<K>::get(p); V v = Gen<V>::get(p);
            m[k] = v;
            ref[k] = v;
            break;
        }
        case 6: case 7: {
            K k = Gen<K>::get(p);
            assert(m.erase(k) == ref.erase(k));
            break;
        }
        case 8: {
            if (m.empty()) break;
            size_t steps = p.ConsumeIntegral<uint32_t>() % m.size();
            auto it = m.begin();
            std::advance(it, static_cast<std::ptrdiff_t>(steps));
            K k = it->first;
            m.erase(it);
            assert(ref.erase(k) == 1);
            assert(m.size() == ref.size());
            assert(!m.contains(k));
            break;
        }
        case 9: {
            K k = Gen<K>::get(p);
            auto it = m.find(k);
            auto r = ref.find(k);
            assert((it == m.end()) == (r == ref.end()));
            if (r != ref.end()) assert(it->second == r->second);
            assert(m.count(k) == ref.count(k));
            assert(m.contains(k) == (r != ref.end()));
            break;
        }
        case 10:
            m.clear();
            ref.clear();
            assert(m.empty());
            break;
        case 11:
            m.reserve(p.ConsumeIntegralInRange<size_t>(0, max_reserve));
            break;
        case 12:
            m.rehash(p.ConsumeIntegralInRange<size_t>(0, max_reserve));
            verify_map(m, ref);
            break;
        case 13:
            if constexpr (has_shrink<MapT>::value) {
                m.shrink_to_fit();
                verify_map(m, ref);
            }
            break;
        case 14: {
            // Copy, then keep mutating the copy independently of the original.
            if (m.size() > kMaxCopy || depth > 0) break;
            MapT c(m);
            verify_map(c, ref);
            std::unordered_map<K, V> cref(ref);
            run_map(p, c, cref, max_reserve, depth + 1);
            verify_map(c, cref);
            verify_map(m, ref);
            break;
        }
        case 15: {
            // Copy-assign into a live, non-empty map.
            if (m.size() > kMaxCopy) break;
            MapT o;
            int n = p.ConsumeIntegralInRange<int>(0, 40);
            for (int j = 0; j < n; ++j) o.insert(std::make_pair(Gen<K>::get(p), Gen<V>::get(p)));
            o = m;
            verify_map(o, ref);
            o = o;  // self-assignment must be a no-op
            verify_map(o, ref);
            break;
        }
        case 16: {
            MapT moved(std::move(m));
            verify_map(moved, ref);
            m = std::move(moved);
            verify_map(m, ref);
            break;
        }
        case 17: {
            MapT o;
            std::unordered_map<K, V> oref;
            int n = p.ConsumeIntegralInRange<int>(0, 20);
            for (int j = 0; j < n; ++j) {
                K k = Gen<K>::get(p); V v = Gen<V>::get(p);
                o.insert(std::make_pair(k, v));
                oref.insert(std::make_pair(k, v));
            }
            m.swap(o);
            ref.swap(oref);
            verify_map(m, ref);
            verify_map(o, oref);
            break;
        }
        case 18:
            m.max_load_factor(load_factor(p));
            break;
        case 19: {
            size_t n = 0;
            for (auto it = m.begin(); it != m.end(); ++it) ++n;
            assert(n == m.size());
            break;
        }
        case 20: {
            // Erase every element matching a predicate while iterating.
            uint8_t bit = p.ConsumeIntegral<uint8_t>();
            for (auto it = m.begin(); it != m.end();) {
                if ((std::hash<K>()(it->first) ^ bit) & 1) {
                    ref.erase(it->first);
                    it = m.erase(it);
                } else
                    ++it;
            }
            verify_map(m, ref);
            break;
        }
        default: {
            K k = Gen<K>::get(p);
            auto r = ref.find(k);
            if (r != ref.end()) assert(m.at(k) == r->second);
            break;
        }
        }
    }
    verify_map(m, ref);
}

template <class MapT, class K, class V> void fuzz_map(FuzzedDataProvider& p, size_t max_reserve = 1u << 16) {
    MapT m(p.ConsumeIntegralInRange<size_t>(0, 64));
    m.max_load_factor(load_factor(p));
    std::unordered_map<K, V> ref;
    run_map(p, m, ref, max_reserve);
}

// ---- sets -----------------------------------------------------------------------------------
template <class SetT, class K> void verify_set(const SetT& s, const std::unordered_set<K>& ref) {
    assert(s.size() == ref.size());
    size_t n = 0;
    for (auto it = s.begin(); it != s.end(); ++it) {
        ++n;
        assert(ref.count(*it) == 1);
    }
    assert(n == ref.size());
    for (const auto& k : ref) assert(s.find(k) != s.end());
}

template <class SetT, class K>
void run_set(FuzzedDataProvider& p, SetT& s, std::unordered_set<K>& ref, int depth = 0) {
    for (int i = 0; i < kMaxOps && p.remaining_bytes() > 0; ++i) {
        switch (p.ConsumeIntegralInRange<int>(0, 15)) {
        case 0: case 1: case 2: {
            K k = Gen<K>::get(p);
            auto a = s.insert(k);
            auto b = ref.insert(k);
            assert(a.second == b.second);
            assert(*a.first == k);
            break;
        }
        case 3: {
            K k = Gen<K>::get(p);
            assert(s.emplace(k).second == ref.emplace(k).second);
            break;
        }
        case 4: case 5: {
            K k = Gen<K>::get(p);
            assert(s.erase(k) == ref.erase(k));
            break;
        }
        case 6: {
            if (s.empty()) break;
            size_t steps = p.ConsumeIntegral<uint32_t>() % s.size();
            auto it = s.begin();
            std::advance(it, static_cast<std::ptrdiff_t>(steps));
            K k = *it;
            s.erase(it);
            assert(ref.erase(k) == 1);
            assert(s.size() == ref.size());
            assert(!s.contains(k));
            break;
        }
        case 7: {
            K k = Gen<K>::get(p);
            bool in = ref.count(k) != 0;
            assert((s.find(k) != s.end()) == in);
            assert(s.count(k) == ref.count(k));
            assert(s.contains(k) == in);
            break;
        }
        case 8:
            s.clear();
            ref.clear();
            assert(s.empty());
            break;
        case 9:
            s.reserve(p.ConsumeIntegralInRange<size_t>(0, 1u << 16));
            break;
        case 10:
            if constexpr (has_rehash<SetT>::value) {
                s.rehash(p.ConsumeIntegralInRange<size_t>(0, 1u << 16));
                verify_set(s, ref);
            }
            break;
        case 11:
            if constexpr (has_shrink<SetT>::value) {
                s.shrink_to_fit();
                verify_set(s, ref);
            }
            break;
        case 12: {
            if (s.size() > kMaxCopy || depth > 0) break;
            SetT c(s);
            verify_set(c, ref);
            std::unordered_set<K> cref(ref);
            run_set(p, c, cref, depth + 1);
            verify_set(c, cref);
            verify_set(s, ref);
            SetT o;
            int n = p.ConsumeIntegralInRange<int>(0, 20);
            for (int j = 0; j < n; ++j) o.insert(Gen<K>::get(p));
            o = s;
            verify_set(o, ref);
            break;
        }
        case 13: {
            SetT moved(std::move(s));
            verify_set(moved, ref);
            s = std::move(moved);
            verify_set(s, ref);
            break;
        }
        case 14: {
            SetT o;
            std::unordered_set<K> oref;
            int n = p.ConsumeIntegralInRange<int>(0, 20);
            for (int j = 0; j < n; ++j) {
                K k = Gen<K>::get(p);
                o.insert(k);
                oref.insert(k);
            }
            s.swap(o);
            ref.swap(oref);
            verify_set(s, ref);
            verify_set(o, oref);
            break;
        }
        default:
            s.max_load_factor(load_factor(p));
            break;
        }
    }
    verify_set(s, ref);
}

template <class SetT, class K> void fuzz_set(FuzzedDataProvider& p) {
    SetT s(p.ConsumeIntegralInRange<size_t>(0, 64));
    s.max_load_factor(load_factor(p));
    std::unordered_set<K> ref;
    run_set(p, s, ref);
}

} // namespace fz
