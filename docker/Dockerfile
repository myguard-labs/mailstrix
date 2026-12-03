# syntax=docker/dockerfile:1@sha256:ecfaec9ed6d810b56388c508f4121597bfbba70d41a6dfeee4d8cad5f295fc32
# strixd — YARA scanner backend for rspamd.
#
# Multi-stage: a Debian builder compiles libyara statically and builds strixd
# with CGO against it (go-yara, yara_static tag), so the final image is a
# distroless nonroot container that needs no libyara at runtime. Public YARA
# rulesets are baked in at build time; a daily rebuild (CACHEBUST) re-pulls the
# latest. Override YARAFORGE_SET/YARAFORGE_URL / SIGBASE_REF to pin.

ARG GO_VERSION=1.26.11
ARG YARA_VERSION=4.5.2

# Build speed: every apt install keeps its package lists and downloaded .debs
# in BuildKit cache mounts (docker-clean would delete the .debs) and runs dpkg
# under eatmydata, which drops its fsync calls; a build container never needs
# them. Ordinary libyara builds reuse compiler objects through a ccache mount;
# the independent reproducibility proof explicitly bypasses that cache.

# ---- libyara (static) -------------------------------------------------------
FROM debian:bookworm-slim@sha256:88200866dfff7ea7f5cbcb6ec7c8a701889efe6fe859fe64d6990e4b07ea4171 AS yara
ARG YARA_VERSION
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean \
    && apt-get update && apt-get install -y --no-install-recommends eatmydata \
    && eatmydata apt-get install -y --no-install-recommends \
        build-essential automake libtool make pkg-config ccache \
        libssl-dev curl ca-certificates python3
RUN curl -fsSL "https://github.com/VirusTotal/yara/archive/refs/tags/v${YARA_VERSION}.tar.gz" \
        -o /tmp/yara.tar.gz \
    && echo "1f87056fcb10ee361936ee7b0548444f7974612ebb0e681734d8de7df055d1ec  /tmp/yara.tar.gz" | sha256sum -c - \
    && mkdir -p /opt/compiler-input-proof \
    && cp /tmp/yara.tar.gz /opt/compiler-input-proof/yara.tar.gz \
    && tar -xzf /tmp/yara.tar.gz -C /tmp \
    && rm /tmp/yara.tar.gz
# The fixed random seed and build-dir prefix map keep libyara.a byte-reproducible,
# so one published marker artifact binds across rebuilds of a release.
# The stack protector, _FORTIFY_SOURCE and -z relro/-z now harden libyara and
# the shipped yarac; ci/ci_elf_hardening_test.py keeps both Dockerfiles in step.
WORKDIR /tmp/yara-${YARA_VERSION}
# No --enable-magic / --enable-cuckoo: email-attachment scanning needs neither,
# and dropping them removes the libmagic/libjansson runtime deps so the
# distroless base-debian13 final image needs only glibc + libssl + libz. Crypto
# (--with-crypto) stays for the "hash" module many public rules use.
ENV CCACHE_DIR=/root/.cache/ccache
# Only the independent reproducibility proof passes 1. Unset is normal caching;
# ccache boolean environment variables must not use 0 as a false default.
ARG CCACHE_DISABLE
RUN --mount=type=cache,target=/root/.cache/ccache \
    if [ -n "$CCACHE_DISABLE" ]; then export CCACHE_DISABLE CCACHE_LOGFILE=/tmp/ccache-repro.log; else unset CCACHE_DISABLE; fi \
    && ./bootstrap.sh \
    && CC="ccache gcc" \
       CFLAGS="-O2 -flto -DNDEBUG -fstack-protector-strong -D_FORTIFY_SOURCE=2 -frandom-seed=mailstrix-yara -ffile-prefix-map=/tmp/yara-${YARA_VERSION}=." \
       LDFLAGS="-flto -frandom-seed=mailstrix-yara -Wl,-z,relro -Wl,-z,now" \
       ./configure --disable-shared --enable-static --with-crypto \
    && make -j"$(nproc)" && make install && ldconfig
# Keep the untouched static compiler for local equivalence controls. Instrument
# only native source read observation points; the runtime leaves logging unset.
COPY docker/compiler-input-capture.h docker/patch-compiler-input-capture.py /tmp/capture/
RUN --mount=type=cache,target=/root/.cache/ccache \
    if [ -n "$CCACHE_DISABLE" ]; then export CCACHE_DISABLE CCACHE_LOGFILE=/tmp/ccache-repro.log; else unset CCACHE_DISABLE; fi \
    && mkdir -p /opt/compiler-input-proof \
    && cp /usr/local/bin/yarac /opt/compiler-input-proof/yarac-original \
    && cp /usr/local/lib/libyara.a /opt/compiler-input-proof/libyara-original.a \
    && python3 /tmp/capture/patch-compiler-input-capture.py . \
    && make -j"$(nproc)" && make install && ldconfig

# ---- generated native test fixture -----------------------------------------
# Run the reviewed generator against this exact instrumented compiler. The
# export is a build artifact, never a tracked opaque fixture or synthetic graph.
FROM yara AS marker-fixture
WORKDIR /src
COPY docker/compile-rules.sh docker/capture-compiler-inputs.py docker/build-marker-artifact.py docker/export-compiler-inputs.py /src/docker/
COPY ci/marker_runtime_fixture.py /src/ci/
RUN mkdir /fixture && python3 /src/ci/marker_runtime_fixture.py \
    && test -s /fixture/marker-runtime.zip

FROM scratch AS marker-fixture-export
COPY --from=marker-fixture /fixture/marker-runtime.zip /marker-runtime.zip

# ---- go build ---------------------------------------------------------------
FROM golang:${GO_VERSION}-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS build
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean \
    && apt-get update && apt-get install -y --no-install-recommends eatmydata \
    && eatmydata apt-get install -y --no-install-recommends \
        gcc pkg-config libssl-dev zlib1g-dev libzstd-dev
# bring in the statically built libyara
COPY --from=yara /usr/local/lib/libyara.a /usr/local/lib/
COPY --from=yara /usr/local/bin/yarac /opt/marker-compiler/yarac
COPY --from=yara /usr/local/include/yara.h /usr/local/include/
COPY --from=yara /usr/local/include/yara/ /usr/local/include/yara/
COPY --from=yara /usr/local/lib/pkgconfig/yara.pc /usr/local/lib/pkgconfig/
WORKDIR /src
COPY . .
# The yara_static tag makes go-yara link libyara.a; libyara's own deps
# (ssl/magic/jansson/z/zstd) and glibc stay dynamically linked and are provided
# by the distroless base-debian13 final image. A full -static glibc link is
# avoided on purpose: it makes dlopen/getaddrinfo fragile at runtime.
ENV CGO_ENABLED=1 \
    PKG_CONFIG="pkg-config --static"
# Reproducible, tamper-evident dependency resolution. Runs after `COPY . .` so the
# source-vendored ./third_party/oleparse replace target is present. No `|| true`:
# a failed download must fail the build, not silently ship a partial module set.
#   go mod download — fetch modules into the cache-mounted /go/pkg/mod
#   go mod verify   — check them against the committed go.sum hashes
#   tidy-drift gate — assert the COMMITTED go.mod/go.sum are already tidy; tidy
#     here would mutate them and mask drift. Fix = commit tidy files, not regen.
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download && go mod verify \
    && cp go.mod /tmp/go.mod.orig && cp go.sum /tmp/go.sum.orig \
    && go mod tidy \
    && diff -u /tmp/go.mod.orig go.mod \
    && diff -u /tmp/go.sum.orig go.sum \
    && rm /tmp/go.mod.orig /tmp/go.sum.orig
ARG VERSION=dev
ARG YARA_VERSION
# Three binaries: the CGO/libyara server (strixd), and two lean CGO-free clients
# built pure-Go with no libyara — strix-scan (the Sieve/LDA exit-code client) and
# strix-milter (the Postfix/Sendmail milter). Both are small static binaries for a
# mail host that only POSTs to a central strixd. main.libyaraVersion is baked from
# YARA_VERSION so `fetch-rules` can refuse a .yac built against a different
# libyara.
# Mount the Go module + build caches so an unchanged-source rebuild reuses
# compiled packages instead of recompiling cold every CI run.
# Hardening (checked on the built binaries by scripts/elf-hardening.py):
#   strixd       PIE through the cgo external link, full RELRO (-z relro -z now),
#                stack protector and _FORTIFY_SOURCE for the cgo C code (libyara
#                gets the same flags in the yara stage).
#   strix-scan,  deliberately static non-PIE (CGO_ENABLED=0, origin/main flags):
#   strix-milter a dynamic PIE needs a libc loader and would break the "static
#                binary you can drop on any mail host" contract on musl/Alpine
#                hosts, and pure Go has no C memory-safety surface. The guard
#                requires them to stay statically linked (no PT_INTERP, no
#                DT_NEEDED) with a non-executable stack.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    marker_library=$(sha256sum /usr/local/lib/libyara.a | cut -d " " -f1) \
    && marker_compiler=$(sha256sum /opt/marker-compiler/yarac | cut -d " " -f1) \
    && CGO_CFLAGS="-O2 -g -fstack-protector-strong -D_FORTIFY_SOURCE=2" \
       go build -trimpath -buildmode=pie -tags yara_static \
        -ldflags "-s -w -extldflags '-Wl,-z,relro -Wl,-z,now' -X main.version=${VERSION} -X main.libyaraVersion=${YARA_VERSION} -X github.com/myguard-labs/mailstrix/internal/mailstrix.markerRuntimeLibYaraSHA256=${marker_library} -X github.com/myguard-labs/mailstrix/internal/mailstrix.markerRuntimeCompilerSHA256=${marker_compiler} -X github.com/myguard-labs/mailstrix/internal/mailstrix.markerRuntimeVersion=${YARA_VERSION}" \
        -o /out/strixd ./cmd/strixd \
    && CGO_ENABLED=0 go build -trimpath \
        -ldflags "-s -w -X main.version=${VERSION}" \
        -o /out/strix-scan ./cmd/strix-scan \
    && CGO_ENABLED=0 go build -trimpath \
        -ldflags "-s -w -X main.version=${VERSION}" \
        -o /out/strix-milter ./cmd/strix-milter

# ---- tests (built into the image build so CI fails on a bad commit) ---------
FROM build AS test
COPY --from=marker-fixture /fixture/marker-runtime.zip /src/ci/testdata/marker-runtime.zip
# The count-mode gate must precede the race suite: a quadratic traversal still
# returns the right closure, but atomically covering it can take unbounded work.
COPY ci/ci_marker_closure_test.py /src/ci/ci_marker_closure_test.py
ARG CHANGED_FILES=""
# CHANGED_FILES intentionally expands to testscope's selector arguments.
# Persist the source- and CHANGED_FILES-bound plan for the following test RUN.
# hadolint ignore=SC2086
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    pkgs="$(go run ./tools/testscope ${CHANGED_FILES})" \
    && printf '%s\n' "$pkgs" > .testscope-packages \
    && case " $pkgs " in \
        *" ./... "* | *" $(go list -m)/internal/mailstrix "*) python3 ci/ci_marker_closure_test.py --native-ci ;; \
    esac
# CHANGED_FILES narrows tests and vet to changed packages and real consumers.
# No list preserves full release/maintenance coverage. Explicit unknown inputs
# fail selection; documentation without a test contract selects no packages.
# Race-instrumented boundary suites can use several GiB each. Run package
# processes serially so their peaks fit the 6 GiB CI runner; retain every test.
# A full run (no CHANGED_FILES) reuses that one test run for a combined
# -coverpkg=./... profile checked by ci/go_coverage.sh; scoped runs skip it
# because a partial total is not comparable to the floor. The ./ci package is
# tested in the same RUN but outside the coverage run: under -race with
# -coverpkg=./... it exceeds the 30m test timeout (about 4x slower). Every
# selected package is tested exactly once; a failing test run stops the RUN
# before the coverage gate, which runs only when the covered run succeeded.
# CHANGED_FILES, pkgs, rest and cipkg are space-separated lists: word splitting
# is intended.
# hadolint ignore=SC2086
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    pkgs="$(cat .testscope-packages)" \
    && echo "go test scope: ${pkgs:-<none, docs-only change>}" \
    && covered="" \
    && if [ -z "$pkgs" ]; then :; \
    elif [ -n "$CHANGED_FILES" ]; then \
        go vet -tags yara_static $pkgs && go test -count=1 -race -p 1 -timeout 30m -tags yara_static $pkgs; \
    else \
        go vet -tags yara_static $pkgs \
        && all="$(go list -tags yara_static $pkgs)" \
        && ci="$(go list -m)/ci" && rest="" && cipkg="" \
        && for p in $all; do if [ "$p" = "$ci" ]; then cipkg="$p"; else rest="$rest $p"; fi; done \
        && if [ -n "$rest" ]; then \
            go test -count=1 -race -p 1 -timeout 30m -tags yara_static -coverpkg=./... -coverprofile=/tmp/cover.out $rest && covered=1; \
        fi \
        && if [ -n "$cipkg" ]; then go test -count=1 -race -p 1 -timeout 30m -tags yara_static $cipkg; fi; \
    fi \
    && if [ -n "$covered" ]; then ci/go_coverage.sh /tmp/cover.out; fi

# ---- binary export (release artifacts; not part of the runtime image) -------
# Optional parity image uses only trusted repository rule sources. It has no
# dependency on the public-rule stage and does not enlarge the production image.
FROM build AS parity-build
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -tags yara_static \
        -ldflags "-X main.isolatedLibyaraVersion=${YARA_VERSION}" \
        -o /out/parity ./tools/parity \
    && go test -c -trimpath -tags yara_static -o /out/parity.test ./tools/parity \
    && mkdir /out/probe-writable

FROM gcr.io/distroless/base-debian13:nonroot@sha256:7088bf1cdc94a65af4e0d5ad94518ed489a372dec1ece38ff4411c6c15fb5864 AS parity-runtime
COPY --from=parity-build /out/parity /usr/local/bin/parity
COPY docker/local-rules/ /usr/share/mailstrix/parity-rules/
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/parity"]
CMD ["isolated-worker-v1"]

# Inert qualification helper is a separate test image, never the worker image.
FROM parity-runtime AS parity-probe-runtime
COPY --from=parity-build /out/parity.test /usr/local/bin/parity
COPY --from=parity-build --chown=65534:65534 /out/probe-writable /probe-writable

FROM scratch AS parity-qualification-bin
COPY --from=parity-build /out/parity.test /parity.test

# `docker buildx build --target bin --platform linux/amd64,linux/arm64
#  --output type=local,dest=dist .` drops just the strixd binary per arch.
FROM scratch AS bin
COPY --from=build /out/strixd /strixd
COPY --from=build /out/strix-scan /strix-scan
COPY --from=build /out/strix-milter /strix-milter
# The exact compiler and static library whose SHA-256 values are linked into
# strixd. docker/Dockerfile.release compiles with them so its marker artifact
# binds to the released binary (libyara.a is not byte-reproducible).
COPY --from=build /opt/marker-compiler/yarac /yarac
COPY --from=build /usr/local/lib/libyara.a /libyara.a

# Post-publication verifier: no baked rules and no production cache mount.
# Keep this before final so an untargeted build still produces the service image.
FROM gcr.io/distroless/base-debian13:nonroot@sha256:7088bf1cdc94a65af4e0d5ad94518ed489a372dec1ece38ff4411c6c15fb5864 AS rules-verifier
COPY --from=build /out/strixd /usr/local/bin/strixd
ENTRYPOINT ["/usr/local/bin/strixd", "fetch-rules", "-verify-only"]

# ---- rules sources ----------------------------------------------------------
# Fetching and filtering the public rulesets is architecture-independent, so it
# runs natively on the build platform; only the compile in `rules` runs per
# target architecture (emulated for a cross build). Unchanged upstream rules
# keep that compile layer cached.
FROM --platform=$BUILDPLATFORM debian:bookworm-slim@sha256:88200866dfff7ea7f5cbcb6ec7c8a701889efe6fe859fe64d6990e4b07ea4171 AS rules-src
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean \
    && apt-get update && apt-get install -y --no-install-recommends eatmydata \
    && eatmydata apt-get install -y --no-install-recommends \
        curl ca-certificates unzip python3
# filter-rules.py must sit beside fetch-rules.sh (resolved via $(dirname "$0"))
# so the `mail` profile per-rule mail-relevance/license filter runs.
COPY docker/fetch-rules.sh docker/filter-rules.py /usr/local/bin/
# Repo-tracked local rules (our own heuristics, e.g. the mraptor-style maldoc
# rule) baked alongside the fetched public sets so they ship in the seed .yac.
COPY docker/local-rules/ /usr/local/share/mailstrix-local-rules/
RUN chmod +x /usr/local/bin/fetch-rules.sh /usr/local/bin/filter-rules.py
ARG CACHEBUST=unset
# LOCAL_ONLY=1 skips all network rule fetches; only docker/local-rules/ are
# compiled into the seed .yac. GitHub CI + release builds set this (the heavy
# public bundle is built by the local nightly cron and shipped via the
# rules-current release, pulled at runtime by --fetch-rules).
ARG LOCAL_ONLY=0
# PERF-25 rule profile: mail (default, conservative prune) | full (every rule).
ARG MAILSTRIX_PROFILE=mail
ARG YARAFORGE_SET=full
# Legacy alias: YARAFORGE_FILTER=0 forces the `full` profile (back-compat).
ARG YARAFORGE_FILTER=1
ARG YARAFORGE_URL=""
ARG SIGBASE_REF=master
ARG ANYRUN_REF=main
ARG ANYRUN=1
ARG DIDIER_REF=master
ARG DIDIER=1
ARG BARTBLAZE_REF=master
ARG BARTBLAZE=1
ARG INQUEST_REF=main
ARG INQUEST=1
ARG CAPE=1
ARG CAPE_REF=master
ARG YARAIFY=1
ARG YARAIFY_URL=""
RUN LOCAL_ONLY="${LOCAL_ONLY}" MAILSTRIX_PROFILE="${MAILSTRIX_PROFILE}" \
        YARAFORGE_SET="${YARAFORGE_SET}" YARAFORGE_FILTER="${YARAFORGE_FILTER}" YARAFORGE_URL="${YARAFORGE_URL}" SIGBASE_REF="${SIGBASE_REF}" \
        ANYRUN="${ANYRUN}" ANYRUN_REF="${ANYRUN_REF}" \
        DIDIER="${DIDIER}" DIDIER_REF="${DIDIER_REF}" \
        BARTBLAZE="${BARTBLAZE}" BARTBLAZE_REF="${BARTBLAZE_REF}" \
        INQUEST="${INQUEST}" INQUEST_REF="${INQUEST_REF}" \
        CAPE="${CAPE}" CAPE_REF="${CAPE_REF}" \
        YARAIFY="${YARAIFY}" YARAIFY_URL="${YARAIFY_URL}" \
        /usr/local/bin/fetch-rules.sh /rules/src \
    && cp /usr/local/share/mailstrix-local-rules/*.yara /rules/src/ \
    && mkdir -p /rules/local-src \
    && cp /usr/local/share/mailstrix-local-rules/*.yara /rules/local-src/

# ---- rules ------------------------------------------------------------------
# FROM the yara stage so we have `yarac` (the libyara compiler) from the exact
# same libyara build go-yara links against — a .yac is version-locked to its
# compiler. Precompile the fetched rulesets into one .yac so the runtime never
# compiles ~10k rules itself (that peaked >3 GB and OOM-killed).
FROM yara AS rules
# python3 is inherited from the yara stage; the sources come from rules-src.
# capture-compiler-inputs.py beside compile-rules.sh ($(dirname "$0") lookup).
COPY docker/compile-rules.sh docker/capture-compiler-inputs.py docker/build-marker-artifact.py /usr/local/bin/
RUN chmod +x /usr/local/bin/compile-rules.sh
COPY --from=rules-src /rules/ /rules/
RUN /usr/local/bin/compile-rules.sh /rules/src /rules/compiled.yac \
    && /usr/local/bin/compile-rules.sh /rules/local-src /rules/local.yac \
    && python3 /usr/local/bin/build-marker-artifact.py /rules \
    && rm -rf /rules/src /rules/local-src \
    && install -d -o 65532 -g 65532 /var/cache/mailstrix \
    && yarac --version 2>/dev/null | grep -oE "[0-9]+[.][0-9]+[.][0-9]+" | head -1 > /rules/libyara.version

# ---- rules export (for the home rule-generation cron; not a runtime image) --
# `docker buildx build --target rules-export --output type=local,dest=out .`
# drops the compiled bundle + the exact libyara/yarac version that wrote it, so
# docker/generate-rules.sh can build the publish manifest. A .yac only loads on a
# matching libyara, so the version is authoritative. Separate from `final` — a
# normal image build never produces this.
FROM rules AS rules-export-inputs
COPY docker/export-compiler-inputs.py /usr/local/bin/
RUN python3 /usr/local/bin/export-compiler-inputs.py export-marker /rules /rules-export

FROM scratch AS rules-export
COPY --from=rules-export-inputs /rules-export/ /

# ---- final (distroless, nonroot) -------------------------------------------
FROM gcr.io/distroless/base-debian13:nonroot@sha256:7088bf1cdc94a65af4e0d5ad94518ed489a372dec1ece38ff4411c6c15fb5864 AS final
COPY --from=build /out/strixd /usr/local/bin/strixd
# strix-scan (the lean CGO-free HTTP client) ships in PATH too, so the same image
# can both SERVE (strixd) and be a labelling client via `docker exec <ctr>
# strix-scan -url http://127.0.0.1:8079 -json -`. Pure-Go, no extra runtime deps.
COPY --from=build /out/strix-scan /usr/local/bin/strix-scan
# strix-milter (the Postfix/Sendmail milter front-end) ships in PATH too, so the
# same image can run the milter alongside — or instead of — the daemon:
#   `docker run … strix-milter -url http://strixd:8079 -listen inet:0.0.0.0:8081`.
# Pure-Go, no extra runtime deps. It always ACCEPTS and stamps a verdict header;
# the MTA turns that into policy.
COPY --from=build /out/strix-milter /usr/local/bin/strix-milter
# The compiled bundle ships as a READ-ONLY seed under /usr/share/mailstrix. At
# startup strixd copies it into the writable cache dir (MAILSTRIX_CACHE_DIR) when that
# is empty/unreadable and serves from there, so a wiped cache bindmount self-heals
# to this tested ruleset and a later `--fetch-rules` can refresh the cache copy
# without touching the image. Mount /var/cache/mailstrix writable (the rootfs stays
# read-only); on a tmpfs mount it simply reseeds from /usr/share each boot.
# Owned root on purpose: the seed is the trust anchor / immutable fallback, so the
# nonroot service user must NOT be able to modify it even on a writable overlay
# rootfs (only /var/cache/mailstrix is service-writable). No --chown = root:root; the
# file stays world-readable (0644 from yarac) so nonroot can still read it to seed.
# The verified transaction includes the bound native marker artifact and graph.
COPY --from=rules-export-inputs /rules-export/ /usr/share/mailstrix/
# local.yac = ONLY the in-repo high-signal local rules, compiled separately. It is
# the targeted ruleset for the oversized-buffer cost gate (MAILSTRIX_BIGFILE_THRESHOLD):
# a multi-MB buffer scanned against the full ~12k-rule bundle is unbounded and can
# time out (fail-open => malware MISSED), so over the threshold strixd scans the raw
# bytes against this small set instead — fast + the local dropper heuristics fire.
COPY --from=build /src/NOTICE /usr/share/mailstrix/NOTICE
# A writable cache dir owned by nonroot, so strixd can seed even with no bindmount
# (a bindmount or tmpfs at /var/cache/mailstrix simply overlays it).
COPY --from=rules --chown=nonroot:nonroot /var/cache/mailstrix /var/cache/mailstrix
ENV MAILSTRIX_SEED_RULES=/usr/share/mailstrix/compiled.yac \
    MAILSTRIX_BIGFILE_RULES=/usr/share/mailstrix/local.yac \
    MAILSTRIX_CACHE_DIR=/var/cache/mailstrix \
    MAILSTRIX_RULES_POLL_INTERVAL=86400 \
    MAILSTRIX_HOST=0.0.0.0 \
    MAILSTRIX_PORT=8079
EXPOSE 8079
USER nonroot
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/strixd", "health"]
ENTRYPOINT ["/usr/local/bin/strixd"]
CMD ["serve"]
