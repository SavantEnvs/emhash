#!/usr/bin/env bash
#
# mayhem/test.sh — RUN emhash's upstream test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Run upstream's whole CI test list (.github/test-list.sh), built by build.sh into build/mayhem-tests/:
# the doctest unit, memory, stress and attack suites. Each binary asserts container behavior against
# known values (doctest CHECK/REQUIRE) and prints
# "[doctest] test cases: T | P passed | F failed | S skipped". A binary that prints no summary
# (e.g. neutered to exit(0)) or exits non-zero counts as a failure. Per-binary timeout 600 s, the
# largest one upstream's ci.yml uses (the whole suite runs in seconds).
TDIR="$SRC/build/mayhem-tests"
shopt -s nullglob
bins=("$TDIR"/test_*)
if [ "${#bins[@]}" -eq 0 ] || [ ! -d "$TDIR/plain" ]; then
  echo "test.sh: no test binaries in $TDIR — build.sh did not build the suite" >&2
  emit_ctrf doctest 0 1 0
  exit 1
fi
passed=0 failed=0 skipped=0
for b in "${bins[@]}"; do
  out=$(timeout 600 "$b" 2>&1); rc=$?
  line=$(printf '%s\n' "$out" | grep -aE '^\[doctest\] test cases:' | tail -1)
  if [ -z "$line" ]; then
    echo "FAIL $(basename "$b"): no doctest summary (rc=$rc)"; failed=$((failed+1)); continue
  fi
  p=$(sed -E 's/.*\| *([0-9]+) passed.*/\1/' <<<"$line")
  f=$(sed -E 's/.*\| *([0-9]+) failed.*/\1/' <<<"$line")
  s=$(sed -E 's/.*\| *([0-9]+) skipped.*/\1/' <<<"$line")
  if [ "$rc" -ne 0 ] && [ "$f" -eq 0 ]; then f=1; fi
  echo "$(basename "$b"): $line (rc=$rc)"
  [ "$f" -eq 0 ] || printf '%s\n' "$out" | tail -40
  passed=$((passed+p)); failed=$((failed+f)); skipped=$((skipped+s))
done

# The two plain (non-doctest) programs upstream's CI also runs: each must exit 0 AND print its
# own known pass line (reproduce_emhash8_bug replays a fixed emhash8 crash input against
# std::unordered_map; debug_all_maps is a TEST_ASSERT suite over all maps). One test each.
plain() {  # plain <binary> <expected pass line>
  local out rc
  out=$(timeout 600 "$TDIR/plain/$1" 2>&1); rc=$?
  if [ "$rc" -eq 0 ] && grep -qF -- "$2" <<<"$out"; then
    echo "$1: passed"; passed=$((passed+1))
  else
    echo "FAIL $1 (rc=$rc, no '$2')"; printf '%s\n' "$out" | tail -40; failed=$((failed+1))
  fi
}
plain reproduce_emhash8_bug "=== Test passed (no bug found with this input) ==="
plain debug_all_maps "*** ALL TESTS PASSED ***"
emit_ctrf doctest "$passed" "$failed" "$skipped"
