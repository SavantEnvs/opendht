#!/usr/bin/env bash
# mayhem/test.sh — run OpenDHT's own cppunit unit tests (built by mayhem/build.sh with normal flags
# in mayhem/out/build-tests; the network-dependent ones are disabled with OPENDHT_TESTS_NETWORK=OFF).
# Each suite asserts values (CPPUNIT_ASSERT_EQUAL on parsed messages, crypto round-trips, storage
# contents, ...); its result counts come from cppunit's "OK (N tests)" / "Run: N Failures: F Errors: E".
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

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

BIN="$SRC/mayhem/out/build-tests"
SUITES=(test_infohash test_value test_crypto test_parsedmessage test_networkengine test_storage
        test_opcache test_valuecache test_threadpool test_dhtrunner)
LOGS=$(mktemp -d "${TMPDIR:-/tmp}/opendht-tests.XXXXXX")
for t in "${SUITES[@]}"; do
  if [ -x "$BIN/$t" ]; then
    ( cd "$LOGS" && "$BIN/$t" > "$LOGS/$t.log" 2>&1; echo $? > "$LOGS/$t.rc" ) &
  else
    echo "MISSING test runner $BIN/$t (build.sh should have built it)" | tee "$LOGS/$t.log"
    echo 127 > "$LOGS/$t.rc"
  fi
done
wait

passed=0 failed=0
for t in "${SUITES[@]}"; do
  log="$LOGS/$t.log"; rc=$(cat "$LOGS/$t.rc" 2>/dev/null || echo 1)
  ok=$(sed -n 's/^OK (\([0-9]*\) tests\{0,1\})$/\1/p' "$log" | tail -1)
  run=$(sed -n 's/^Run: *\([0-9]*\).*/\1/p' "$log" | tail -1)
  if [ -n "$ok" ] && [ "$rc" -eq 0 ] && [ "$ok" -gt 0 ]; then
    passed=$(( passed + ok )); echo "PASS $t: $ok tests"
  elif [ -n "$run" ]; then
    f=$(sed -n 's/.*Failures: *\([0-9]*\).*/\1/p' "$log" | tail -1); e=$(sed -n 's/.*Errors: *\([0-9]*\).*/\1/p' "$log" | tail -1)
    bad=$(( ${f:-0} + ${e:-0} )); [ "$bad" -gt 0 ] || bad=1
    passed=$(( passed + (run > bad ? run - bad : 0) )); failed=$(( failed + bad ))
    echo "FAIL $t (rc=$rc):"; tail -30 "$log"
  else
    failed=$(( failed + 1 )); echo "FAIL $t (rc=$rc, no cppunit summary):"; tail -30 "$log"
  fi
done
rm -rf "$LOGS"
emit_ctrf "cppunit" "$passed" "$failed" 0
