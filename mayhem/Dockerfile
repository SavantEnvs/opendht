# syntax=docker/dockerfile:1.7
# Commit image for OpenDHT: builds the static libopendht with ASan+UBSan, the libFuzzer harnesses in
# mayhem/harnesses/, and upstream's cppunit suite (normal flags) that mayhem/test.sh runs.
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
ARG SOURCE_DATE_EPOCH
ARG SANITIZER_FLAGS
ARG COVERAGE_FLAGS=
ARG MAYHEM_JOBS=

# Upstream's build dependencies (BUILD.md / CMakeLists pkg-config lookups), from apt.
USER root
RUN [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ; \
    apt-get update && apt-get install -yq --no-install-recommends \
        libgnutls28-dev nettle-dev libargon2-dev libfmt-dev libmsgpack-cxx-dev \
        libjsoncpp-dev libcppunit-dev libasio-dev pkg-config cmake ninja-build curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# simdutf is not packaged in Debian trixie; upstream's CMake would FetchContent v8.0.0 from GitHub.
# Build that exact release once, statically, into /opt/toolchains/deps (SPEC §6.2 item 19) and let
# pkg-config find it, so build.sh runs offline with OPENDHT_DOWNLOAD_DEPS=OFF.
ARG SIMDUTF_VER=8.0.0
ARG SIMDUTF_SHA256=a21c34c52d91a229591e4ebc8822a876604cf2fffeac9ec065bfda7cbfb9d680
RUN d=/opt/toolchains/deps/simdutf-${SIMDUTF_VER} && mkdir -p "$d/src" /tmp/dep-build \
 && curl -fsSL -o /tmp/dep.tgz https://github.com/simdutf/simdutf/archive/refs/tags/v${SIMDUTF_VER}.tar.gz \
 && echo "${SIMDUTF_SHA256}  /tmp/dep.tgz" | sha256sum -c - \
 && tar -xzf /tmp/dep.tgz --strip-components=1 -C "$d/src" \
 && cmake -S "$d/src" -B /tmp/dep-build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_CXX_FLAGS="-O2 -g -gdwarf-3" -DBUILD_SHARED_LIBS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
      -DSIMDUTF_TESTS=OFF -DSIMDUTF_TOOLS=OFF -DSIMDUTF_BENCHMARKS=OFF -DSIMDUTF_ICONV=OFF \
      -DCMAKE_INSTALL_PREFIX="$d" -DCMAKE_INSTALL_LIBDIR=lib \
 && cmake --build /tmp/dep-build -j"$(nproc)" && cmake --install /tmp/dep-build \
 && rm -rf /tmp/dep-build /tmp/dep.tgz && chmod -R a+rX "$d"
ENV PKG_CONFIG_PATH=/opt/toolchains/deps/simdutf-8.0.0/lib/pkgconfig

USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
