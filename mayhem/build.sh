#!/usr/bin/env bash
#
# mayhem/build.sh — build emhash's fuzz harnesses and its doctest unit suite.
#
# emhash is header-only (include/emhash, include/emilib), so "building the project with the
# sanitizer flags" means compiling each harness TU — which instantiates the containers — with
# $SANITIZER_FLAGS + $DEBUG_FLAGS. Each harness is linked twice: with $LIB_FUZZING_ENGINE
# (/mayhem/<name>) and with $STANDALONE_FUZZ_MAIN (/mayhem/<name>-standalone).
# Upstream's test suite (tests/{unit,memory,stress,attack}, doctest, plus two plain programs) is built
# with normal flags into build/mayhem-tests/
# (gitignored by upstream's `build/` rule), which mayhem/test.sh runs.
#
# Idempotent and offline: no network, no configure state; re-running just recompiles.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# emilib headers use SSE2 intrinsics (tests/CMakeLists.txt passes -msse2 too). assert() is the
# harness oracle, so NDEBUG must stay undefined.
CXXSTD="-std=c++17 -msse2 -UNDEBUG"
INC="-I$SRC/include -I$SRC/tests -I$SRC/tests/common -I$SRC/mayhem/harnesses"

OBJ="$SRC/build/mayhem-obj"
mkdir -p "$OBJ" "$SRC/build/mayhem-tests"

# LeakSanitizer off at build time (leaks are not the bug class we fuzz for); C driver for standalone.
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OBJ/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"

HARNESSES=(
  tests/fuzz/fuzz_emhash_all.cpp     # upstream
  tests/fuzz/fuzz_emilib_all.cpp     # upstream
  tests/fuzz/fuzz_extreme.cpp        # upstream
  mayhem/harnesses/fuzz_string_maps.cpp
  mayhem/harnesses/fuzz_sets.cpp
  mayhem/harnesses/fuzz_lru.cpp
  mayhem/harnesses/fuzz_loadfactor.cpp
  mayhem/harnesses/fuzz_emihmap1d.cpp
  mayhem/harnesses/fuzz_bad_hash.cpp
)

pids=()
run() { "$@" & pids+=($!); if [ "${#pids[@]}" -ge "$MAYHEM_JOBS" ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi; }

for h in "${HARNESSES[@]}"; do
  name=$(basename "$h" .cpp)
  run $CXX $CXXSTD $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE $INC "$SRC/$h" "$OBJ/lsan_off.o" \
      -o "$SRC/$name"
  run $CXX $CXXSTD $SANITIZER_FLAGS $DEBUG_FLAGS $INC "$SRC/$h" "$OBJ/standalone_main.o" "$OBJ/lsan_off.o" \
      -o "$SRC/$name-standalone"
done

# Upstream's whole CI test list (.github/test-list.sh, ci.yml "Build all tests") with its normal
# flags (-O2, no sanitizers) — the functional oracle for test.sh. Doctest programs are named
# test_*; the two plain programs (reproduce_emhash8_bug, the CTest regression, and debug_all_maps)
# go to build/mayhem-tests/plain/ because they print their own pass line, not a doctest summary.
TFLAGS="$CXXSTD -O2 $COVERAGE_FLAGS $INC"
mkdir -p "$SRC/build/mayhem-tests/plain"
for t in "$SRC"/tests/unit/test_*.cpp "$SRC"/tests/memory/test_*.cpp "$SRC"/tests/stress/test_*.cpp; do
  run $CXX $TFLAGS "$t" -pthread -o "$SRC/build/mayhem-tests/$(basename "$t" .cpp)"
done
for t in "$SRC"/tests/attack/test_*.cpp; do   # upstream builds these with -DEMH_SAFE_PSL
  run $CXX $TFLAGS -DEMH_SAFE_PSL "$t" -pthread -o "$SRC/build/mayhem-tests/$(basename "$t" .cpp)"
done
run $CXX $TFLAGS "$SRC/tests/fuzz/reproduce_emhash8_bug.cpp" -o "$SRC/build/mayhem-tests/plain/reproduce_emhash8_bug"
run $CXX $CXXSTD -g -O0 $COVERAGE_FLAGS $INC "$SRC/tests/debug/debug_all_maps.cpp" -o "$SRC/build/mayhem-tests/plain/debug_all_maps"

for p in "${pids[@]}"; do wait "$p"; done

for h in "${HARNESSES[@]}"; do
  name=$(basename "$h" .cpp)
  test -x "$SRC/$name" && test -x "$SRC/$name-standalone"
done
ls "$SRC"/build/mayhem-tests/test_* >/dev/null
test -x "$SRC/build/mayhem-tests/plain/reproduce_emhash8_bug" && test -x "$SRC/build/mayhem-tests/plain/debug_all_maps"
echo "build.sh: built ${#HARNESSES[@]} harnesses + upstream test suite"
