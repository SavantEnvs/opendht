#!/usr/bin/env bash
# mayhem/build.sh — OpenDHT: sanitized static libopendht + libFuzzer harnesses (+ -standalone
# reproducers), and upstream's cppunit suite with normal flags for mayhem/test.sh.
# Re-runnable and offline: every dependency is from apt or /opt/toolchains/deps (simdutf), and
# OPENDHT_DOWNLOAD_DEPS=OFF keeps CMake from FetchContent-ing anything.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${PKG_CONFIG_PATH:=/opt/toolchains/deps/simdutf-8.0.0/lib/pkgconfig}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS PKG_CONFIG_PATH

cd "$SRC"
OUT="$SRC/mayhem/out"        # gitignored by mayhem/.gitignore
mkdir -p "$OUT"

COMMON_CMAKE=(-G Ninja -DBUILD_SHARED_LIBS=OFF -DOPENDHT_DOWNLOAD_DEPS=OFF -DOPENDHT_TOOLS=OFF
  -DOPENDHT_PEER_DISCOVERY=OFF -DOPENDHT_C=OFF -DOPENDHT_PYTHON=OFF -DOPENDHT_PROXY_SERVER=OFF
  -DOPENDHT_PROXY_CLIENT=OFF -DOPENDHT_HTTP=OFF -DOPENDHT_TESTS_NETWORK=OFF)

# 1) The library, instrumented (fuzzer-no-link adds SanitizerCoverage to the project code).
FUZZ_CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
[ -n "$SANITIZER_FLAGS" ] || FUZZ_CFLAGS="$DEBUG_FLAGS -fsanitize=fuzzer-no-link"
cmake -S . -B "$OUT/build-fuzz" "${COMMON_CMAKE[@]}" -DCMAKE_BUILD_TYPE=RelWithDebInfo -DBUILD_TESTING=OFF \
  -DCMAKE_C_FLAGS="$FUZZ_CFLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_CFLAGS" \
  -DCMAKE_C_FLAGS_RELWITHDEBINFO="-O1" -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="-O1"
cmake --build "$OUT/build-fuzz" -j"$MAYHEM_JOBS" --target opendht

# 2) Harnesses: libFuzzer binary + standalone reproducer each. The harness TUs get SanitizerCoverage
#    too (fuzzer-no-link): much of the decoded code (default_types.h, msgpack-c) is header-inlined
#    into them, so without it libFuzzer/Mayhem see no edges for it.
DEPS_LIBS=$(pkg-config --libs gnutls nettle hogweed libargon2 fmt jsoncpp simdutf)
INC=(-I"$SRC/include" $(pkg-config --cflags jsoncpp simdutf) -DOPENDHT_JSONCPP)
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"
FUZZERS=(fuzz_packet fuzz_packet_session fuzz_value fuzz_certificate fuzz_crypto_objects fuzz_query
         fuzz_default_types fuzz_value_json fuzz_load_state)
for f in "${FUZZERS[@]}"; do
  $CXX -std=c++17 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link "${INC[@]}" -c "$SRC/mayhem/harnesses/$f.cpp" -o "$OUT/$f.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/$f.o" "$OUT/lsan_off.o" \
    "$OUT/build-fuzz/libopendht.a" $DEPS_LIBS -lpthread -o "$SRC/mayhem/out/$f"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/$f.o" "$OUT/standalone_main.o" "$OUT/lsan_off.o" \
    "$OUT/build-fuzz/libopendht.a" $DEPS_LIBS -lpthread -o "$SRC/mayhem/out/$f-standalone"
done

# 3) Upstream's cppunit unit tests, normal flags (separate tree), for mayhem/test.sh.
cmake -S . -B "$OUT/build-tests" "${COMMON_CMAKE[@]}" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS" \
  -DCMAKE_EXE_LINKER_FLAGS="$COVERAGE_FLAGS"
cmake --build "$OUT/build-tests" -j"$MAYHEM_JOBS"
