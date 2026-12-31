# valvur scanner image.
#
# Scanners are pinned to exact versions (F2.2). Non-root, read-only root filesystem,
# no capabilities (F10.2). No GPL/AGPL components added by us (ADR-0005).
#
# The vulnerability DB is deliberately NOT baked in — 1.2GB unpacked, and baking it
# would tie advisory freshness to image release cadence (ADR-0012).
#
# Every base is pinned by DIGEST with its tag in the comment above, so Dependabot can
# still see what it tracks (task 15.1). We pin GitHub Actions to commit SHAs because
# a tag is a mutable pointer; every FROM here was pinned by tag, which is the same
# defect in the build that signs our releases. These are INDEX digests — pinning a
# child manifest would silently break the multi-arch build from Phase 13 by resolving
# to one architecture whatever --platform asked for.

# Opengrep publishes signed static Linux binaries but no image (one per architecture since
# 2.0.0, which dropped the separate musllinux build; it runs on Alpine, measured). LGPL-2.1, and the
# consortium fork of Semgrep — see ADR-0004 for why not Semgrep itself.
#
# Fetched per architecture (task 15.4). Both binaries used to be ADDed and the unused
# one deleted, but layers are additive so `rm` reclaims nothing: measured at ~98MB of
# binaries plus a 50MB copy, carried by every image, for a 50MB tool. The stage below
# downloads the one the platform being built needs, and nothing else. (2.0.0's binary is
# 165 MB, and is all there is: nothing is unpacked from it.)
#
# One stage, not one per architecture selected by `FROM opengrep-${TARGETARCH}` (R27.3,
# D63b): Scorecard reads a FROM that names a variable as an image not pinned by hash,
# and `COPY --from` cannot take the variable instead (BuildKit refuses the expansion,
# measured). So no FROM here names a variable.
#
# The digests are verified (task 15.2). These were previously fetched over HTTPS and
# trusted — in the build that signs our releases, where a compromised binary would
# not merely run but be signed with our identity and logged as authentic. Opengrep
# signs each release keylessly with sigstore, from its own workflow: on `main` for 2.0.0,
# as before 1.30.2, and on a branch named for the release in between:
#   identity  https://github.com/opengrep/opengrep/.github/workflows/rolling-release.yml@refs/heads/main
#   issuer    https://token.actions.githubusercontent.com
# Both signatures checked against their Fulcio certificates 2026-12-10, and these are the
# digests of those artifacts. `scripts/verify-opengrep.sh` re-checks the signatures in CI;
# the check below is the deterministic half — no network, and it fails the build
# rather than baking in whatever was served.
ARG OPENGREP_SHA256_AMD64=c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74
ARG OPENGREP_SHA256_ARM64=135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca
ARG OPENGREP_URL=https://github.com/opengrep/opengrep/releases/download/v2.2.0

FROM python:3.12-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 AS opengrep
ARG TARGETARCH
ARG OPENGREP_SHA256_AMD64
ARG OPENGREP_SHA256_ARM64
ARG OPENGREP_URL
# Python's urllib, not BusyBox's wget: it reads SSL_CERT_FILE, which a build behind a
# re-terminating proxy names (scripts/cloud_image.py). An unknown platform, or no
# TARGETARCH at all (a builder without BuildKit), fails here, by name.
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) asset=opengrep_linux_x86; sha="$OPENGREP_SHA256_AMD64" ;; \
      arm64) asset=opengrep_linux_aarch64; sha="$OPENGREP_SHA256_ARM64" ;; \
      *) echo "no Opengrep binary for platform '${TARGETARCH}'" >&2; exit 1 ;; \
    esac; \
    python3 -c 'import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], "/opengrep")' \
      "$OPENGREP_URL/$asset"; \
    echo "$sha  /opengrep" | sha256sum -c -; \
    chmod 755 /opengrep

# Gitleaks, built from its source with a current Go (the owner, 2026-10-25). Its last
# release, 8.30.1 (2026-03-12), ships a binary built with go1.24.13, which Go stopped
# supporting when go1.26 was released: R43.4's image gate counted 69 findings in it. This
# builds the same release from its Go module, v8.30.1, as Go's checksum database records
# it (`GITLEAKS_SUM`). The module is commit 8d1f98c. The tag has since moved to 83d9cd6,
# the commit the published binary's build information names, which changes
# `.goreleaser.yml` alone, so the Go source is the same. Static, path-free, with the
# version set as upstream sets it, so two builds of one tree are one binary. MIT.
# Dependabot's docker ecosystem moves the Go base. The project has merged only Dependabot's
# action updates since July, so its own modules stay where 8.30.1 left them, and 25
# advisories with a fix waited in them as acceptances: `GITLEAKS_RAISE` raises them (D81w),
# `mholt/archives` with `rardecode`, whose new reader it needs to build.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS gitleaks
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SUM=h1:PmEvCfVI7ti9dV3s5aMZUY7sS2GxRvG3yzih7E+cS3w=
ARG GITLEAKS_RAISE="github.com/andybalholm/brotli@v1.2.7 github.com/klauspost/compress@v1.20.2 github.com/mholt/archives@v0.1.5 github.com/nwaples/rardecode/v2@v2.4.1 github.com/ulikunitz/xz@v0.5.17 golang.org/x/crypto@v0.58.1-0.20261009181718-2f1f834330b2 golang.org/x/sys@v0.49.0 golang.org/x/text@v0.43.0"
RUN set -eu; \
    module="github.com/zricethezav/gitleaks/v8@v${GITLEAKS_VERSION}"; \
    go mod download -json "$module" > /module.json; \
    grep -qF "\"Sum\": \"${GITLEAKS_SUM}\"" /module.json; \
    cp -R "$(go env GOMODCACHE)/$module" /src; chmod -R u+w /src; cd /src; \
    for raise in ${GITLEAKS_RAISE}; do \
      test "$(go list -m -f '{{.Version}}' "${raise%@*}")" != "${raise#*@}" \
        || { echo "Gitleaks ${GITLEAKS_VERSION} already requires $raise: drop it from GITLEAKS_RAISE" >&2; exit 1; }; \
    done; \
    if [ -n "${GITLEAKS_RAISE}" ]; then \
      go get ${GITLEAKS_RAISE} > /raise.log 2>&1 || { cat /raise.log >&2; exit 1; }; \
      cat /raise.log; \
      if grep -q downgraded /raise.log; then echo "GITLEAKS_RAISE lowers a module" >&2; exit 1; fi; \
    fi; \
    CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly go build -trimpath -buildvcs=false \
      -ldflags="-X=github.com/zricethezav/gitleaks/v8/version.Version=v${GITLEAKS_VERSION}" \
      -o /gitleaks .; \
    /gitleaks version
# Trivy, OSV-Scanner and Syft are built from their release's source too (D81w, the owner,
# 2026-10-31): on that day their published binaries linked 8 advisories that their projects
# had fixed on their main branches and not released. Each stage is Gitleaks' shape: the
# release's module, verified against Go's checksum database (`_SUM`), built with the Go every
# stage here shares, with the flags and version upstream's release build sets. `_RAISE`
# raises a linked module to the fixed version of an advisory the image gate names, each at an
# exact version, and nothing else: the build refuses a raise the release already requires,
# so an upgrade drops it, and one that would lower a module. A release moves `_VERSION` and
# `_SUM` together (`docs/MAINTENANCE.md`); the watchdog reports a new one, since Dependabot
# no longer can. Apache-2.0, each.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS trivy
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SUM=h1:B3EW+sy125g++U1Qp6L4WUd1Yw4JKMM1KI7hQxH+oIA=
ARG TRIVY_RAISE="go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc@v1.48.0 go.opentelemetry.io/otel/exporters/otlp/otlptrace@v1.48.0 go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc@v1.48.0 golang.org/x/net@v0.64.0"
RUN set -eu; \
    module="github.com/aquasecurity/trivy@v${TRIVY_VERSION}"; \
    go mod download -json "$module" > /module.json; \
    grep -qF "\"Sum\": \"${TRIVY_SUM}\"" /module.json; \
    cp -R "$(go env GOMODCACHE)/$module" /src; chmod -R u+w /src; cd /src; \
    for raise in ${TRIVY_RAISE}; do \
      test "$(go list -m -f '{{.Version}}' "${raise%@*}")" != "${raise#*@}" \
        || { echo "Trivy ${TRIVY_VERSION} already requires $raise: drop it from TRIVY_RAISE" >&2; exit 1; }; \
    done; \
    if [ -n "${TRIVY_RAISE}" ]; then \
      go get ${TRIVY_RAISE} > /raise.log 2>&1 || { cat /raise.log >&2; exit 1; }; \
      cat /raise.log; \
      if grep -q downgraded /raise.log; then echo "TRIVY_RAISE lowers a module" >&2; exit 1; fi; \
    fi; \
    CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly go build -trimpath -buildvcs=false \
      -ldflags="-s -w -X=github.com/aquasecurity/trivy/pkg/version/app.ver=${TRIVY_VERSION}" \
      -o /trivy ./cmd/trivy; \
    /trivy --version
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS osv
ARG OSV_SCANNER_VERSION=2.8.0
ARG OSV_SCANNER_SUM=h1:pTf2UOEaGxrw+CZ4+WYr2E4DcHDUFKHOcczDS8aiAww=
ARG OSV_SCANNER_RAISE=""
RUN set -eu; \
    module="github.com/google/osv-scanner/v2@v${OSV_SCANNER_VERSION}"; \
    go mod download -json "$module" > /module.json; \
    grep -qF "\"Sum\": \"${OSV_SCANNER_SUM}\"" /module.json; \
    cp -R "$(go env GOMODCACHE)/$module" /src; chmod -R u+w /src; cd /src; \
    for raise in ${OSV_SCANNER_RAISE}; do \
      test "$(go list -m -f '{{.Version}}' "${raise%@*}")" != "${raise#*@}" \
        || { echo "OSV-Scanner ${OSV_SCANNER_VERSION} already requires $raise: drop it from OSV_SCANNER_RAISE" >&2; exit 1; }; \
    done; \
    if [ -n "${OSV_SCANNER_RAISE}" ]; then \
      go get ${OSV_SCANNER_RAISE} > /raise.log 2>&1 || { cat /raise.log >&2; exit 1; }; \
      cat /raise.log; \
      if grep -q downgraded /raise.log; then echo "OSV_SCANNER_RAISE lowers a module" >&2; exit 1; fi; \
    fi; \
    CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly go build -trimpath -buildvcs=false \
      -ldflags="-s -w -X=github.com/google/osv-scanner/v2/internal/version.OSVVersion=${OSV_SCANNER_VERSION}" \
      -o /osv-scanner ./cmd/osv-scanner; \
    /osv-scanner --version
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS syft
ARG SYFT_VERSION=1.58.0
ARG SYFT_SUM=h1:5kkSfVrbJLKl0KjjgPnGNVFN7JLdXM//ACTHuzucBjk=
ARG SYFT_RAISE="golang.org/x/net@v0.64.0"
RUN set -eu; \
    module="github.com/anchore/syft@v${SYFT_VERSION}"; \
    go mod download -json "$module" > /module.json; \
    grep -qF "\"Sum\": \"${SYFT_SUM}\"" /module.json; \
    cp -R "$(go env GOMODCACHE)/$module" /src; chmod -R u+w /src; cd /src; \
    for raise in ${SYFT_RAISE}; do \
      test "$(go list -m -f '{{.Version}}' "${raise%@*}")" != "${raise#*@}" \
        || { echo "Syft ${SYFT_VERSION} already requires $raise: drop it from SYFT_RAISE" >&2; exit 1; }; \
    done; \
    if [ -n "${SYFT_RAISE}" ]; then \
      go get ${SYFT_RAISE} > /raise.log 2>&1 || { cat /raise.log >&2; exit 1; }; \
      cat /raise.log; \
      if grep -q downgraded /raise.log; then echo "SYFT_RAISE lowers a module" >&2; exit 1; fi; \
    fi; \
    CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly go build -trimpath -buildvcs=false -tags=containers_image_openpgp,exclude_graphdriver_btrfs \
      -ldflags="-s -w -X=main.version=${SYFT_VERSION}" \
      -o /syft ./cmd/syft; \
    /syft version

FROM python:3.12-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89
ARG VALVUR_VERSION=0.0.0-dev
LABEL org.opencontainers.image.source="https://github.com/MaverickHQ/valvur"
LABEL org.opencontainers.image.description="Fully offline security scanner for AI-generated code"
LABEL org.opencontainers.image.licenses="Apache-2.0"
# Read by the shim to refuse an incompatible pair (F1.9). ADR-0001 accepted two
# artifacts on condition this check existed.
LABEL org.opencontainers.image.version="${VALVUR_VERSION}"
# The shim/image protocol this image speaks (26.3.1): docs/PROTOCOL.md is the
# contract, `compat.PROTOCOL` the shim's side, and a test holds all three to the
# same number. A change that breaks anything on that page bumps it here and there.
LABEL org.valvur.protocol="2"

# `rm -f /var/cache/apk/*`, in the one step that calls apk: apk-tools 3 writes
# each repository's index there even under `--no-cache`, and Alpine republishes an index
# whenever any package moves, so two builds of one tree differed on 2026-11-21 (run
# 44916424890) and every image since Alpine 3.24 carried 3 MB of it.
# Alpine packages raised past the base (the owner, 2026-11-21). A base image is rebuilt
# days or weeks after Alpine's repository takes a fix: on 2026-11-19 the image gate blocked
# on 22 advisories in krb5-libs 1.22.2-r1 and zlib 1.3.2-r1, fixed in the repository since
# before the tag last moved (2026-11-12) and in no digest of it, and two days later on ten
# more in OpenSSL 3.5.9-r0, fixed the day that scan ran. On 2026-12-01 Alpine replaced
# 3.5.9-r1, and the published image's gate blocked on 17 in OpenSSL 3.5.9-r1 and BusyBox
# 1.37.0-r31 (run 47024555316): OpenSSL moves to 3.5.10-r0, BusyBox's three to 1.37.0-r32.
# On 2026-12-10 the gate blocked on ten more in sqlite-libs 3.53.4-r0, raised to 3.54.1-r0.
# By 2026-12-16 Alpine had replaced both, with 3.54.1-r1 and BusyBox 1.37.0-r34, and the
# build stopped (run 49824276435): the four raises moved with them. By 2026-12-23 BusyBox
# was 1.37.0-r35 (run 51313594593), and its three raises moved again. By 2026-12-31 Alpine
# had replaced sqlite-libs 3.54.1-r1 with 3.54.1-r2, and the build stopped at `apk add`:
# its raise moved with it.
# `ALPINE_RAISE` raises a
# package of the base to an advisory's fixed version, each at an exact version, and nothing
# else, as `<SCANNER>_RAISE` raises a Go module: the build refuses a raise the base already
# carries, so a moved base drops it, and one for a package the base lacks. Alpine keeps one
# version of a package, so a later one there stops this step too, and the raise moves with
# it. Before any other package is installed. `tests/test_alpine_raise.py` runs this step.
# `--no-logfile`: Alpine 3.24's apk-tools 3 appends each call, with the time it ran, to
# the base's `/var/log/apk.log`, the one file two builds of one tree then differed in.
ARG ALPINE_RAISE="busybox=1.37.0-r35 busybox-binsh=1.37.0-r35 libcrypto3=3.5.10-r0 libssl3=3.5.10-r0 sqlite-libs=3.54.1-r2 ssl_client=1.37.0-r35 zlib=1.4-r0"
RUN set -eu; \
    for raise in ${ALPINE_RAISE}; do \
      name="${raise%%=*}"; \
      have="$(awk -v p="P:$name" '$0 == p { held = 1 } held && /^V:/ { print substr($0, 3); exit }' /lib/apk/db/installed)"; \
      test -n "$have" \
        || { echo "the base has no $name: drop $raise from ALPINE_RAISE" >&2; exit 1; }; \
      test "$(apk version -t "$have" "${raise#*=}")" = "<" \
        || { echo "the base already carries $name $have: drop $raise from ALPINE_RAISE" >&2; exit 1; }; \
    done; \
    apk add --no-logfile --no-cache ${ALPINE_RAISE}; \
    rm -f /var/cache/apk/*
# Only the packages valvur loads (R44.11, D81ac). 22 of the 51 findings that 1.6.2 answered
# were in krb5-libs, which the image held for one reason: CPython's `nis` module links
# libtirpc and libnsl, and libtirpc links Kerberos. Nothing in the image imports `nis`
# (measured: not Checkov, not valvur, not the standard library), and Python 3.13 removed it.
# So the module goes, and with it the nine packages that hung from it. The base names its
# libraries through one virtual package, `.python-rundeps`. The ones that stay are named
# here instead, from what is already installed (`--no-network`), and the virtual is dropped.
# `musl-utils` goes too, and `scanelf` with it: four programs (`getconf`, `getent`, `iconv`,
# `ldconfig`) and the ELF scanner the base's build used. The end-to-end suite passes without
# them, and `ctypes.util.find_library` answers as it did with them: nothing, on musl.
# A package's bytes remain in the base's layer; its files are gone from the image, which
# is what the image gate reads. `.github/image-packages.txt` names what the image holds,
# and `tests/test_image_packages.py` holds the image to it.
RUN rm -f /usr/local/lib/python3.12/lib-dynload/nis.cpython-312-*.so \
 && apk add --no-logfile --no-network gdbm libbz2 libcrypto3 libffi libncursesw libpanelw \
        libssl3 libuuid readline sqlite-libs xz-libs zlib \
 && apk del --no-logfile --no-network .python-rundeps musl-utils \
 && rm -f /var/cache/apk/*

COPY --from=gitleaks /gitleaks               /usr/local/bin/gitleaks
COPY --from=trivy    /trivy                   /usr/local/bin/trivy
COPY --from=osv      /osv-scanner             /usr/local/bin/osv-scanner
COPY --from=syft     /syft                    /usr/local/bin/syft
COPY --from=opengrep /opengrep                /usr/local/bin/opengrep
# Until 2.0.0 Opengrep was one file that unpacked 239 MB of itself under XDG_CACHE_HOME,
# and this image unpacked it here once, so that /tmp could be noexec for every tool
# (D54a). 2.0.0 is a native binary and unpacks nothing (R53.4): /tmp is noexec all the
# same, and the image is 139 MB smaller. The directory stays, empty, because a 1.6.x
# shim running this image still points XDG_CACHE_HOME at it.
RUN mkdir -p /opt/opengrep && chmod a+rX /opt/opengrep

# Checkov is Python, and the only Scanner that is. It goes into its own virtual
# environment, hash-locked (task 23.4.1): `requirements-checkov.txt` pins every one
# of its ~96 transitive packages by version and sha256, generated from
# `requirements-checkov.in` by `scripts/lock-checkov.sh`, and `--require-hashes`
# refuses anything else. Until this, `pip install checkov==<version>` resolved those
# 96 packages afresh on every build — the one input of the image we sign with our
# identity that was not pinned by hash — and they shared valvur's interpreter.
# Dependabot watches the lock. `--no-deps` because the lock is complete — every
# package, every hash — and because it carries one deliberate override
# (`requirements-checkov.overrides`): Checkov pins an asteval with two sandbox-escape
# advisories, and the lock ships the fixed release instead; pip's resolver would
# refuse the pair, and the lock is the resolution. Before our own files, so that
# editing a Check or a rule rebuilds only the layers below and never this one.
#
# From wheels alone, with no compiler (R44.10, D81ab). Until then this step added
# `gcc`, `musl-dev` and `libffi-dev` at whatever version Alpine held that day, and a
# package compiled here would have differed between two builds of one tree. Measured
# 2026-11-22: every package in the lock has a musl wheel for both architectures, and
# the lock holds its hash. `--only-binary=:all:` makes a later one without a wheel
# fail the build, instead of compiling in silence.
#
# Bytecode is compiled here and kept (28.2.1). Until then the layer ended by
# deleting every `__pycache__` under `/opt/checkov` and `/usr/local` — and the
# container runs on a read-only root as a non-root user with
# `PYTHONDONTWRITEBYTECODE=1`, so every Checkov start compiled its 3,913 modules
# from source: profiled at 2.6 s of `compile` per run, `checkov --version` 5.9 s
# cold against 1.3 s with bytecode. The stdlib's bytecode, which the base image
# ships, is kept for the same reason (0.35 s against 0.06 s for the imports a Check
# makes). The size the bytecode costs is measured in 28.2.1's STATUS note.
# `--invalidation-mode unchecked-hash` and `PYTHONHASHSEED=0` (28.4.5): a `.pyc`
# otherwise records its source's mtime, which is the build's wall clock, and
# marshals its constants in an order the process's hash seed decides — measured:
# with the mtime fixed and the seed random, all 5,533 `.pyc` files still differed
# between two builds of one tree, and nothing else in the layer did. Serial, not
# `-j 0`: the workers' own seeds are as random as the parent's. `-f`, and pip's
# `--no-compile`: pip writes timestamp-mode `.pyc` as it installs, and compileall
# without `-f` reads their header, finds them "current" and leaves them — which is
# how the first two fixes changed nothing (measured: flags 0, mtime = wall clock).
COPY requirements-checkov.txt /opt/checkov-requirements.txt
RUN python3 -m venv --without-pip /opt/checkov \
 && pip --python /opt/checkov/bin/python install --no-cache-dir --no-deps --no-compile \
        --only-binary=:all: --require-hashes -r /opt/checkov-requirements.txt \
 && test -x /opt/checkov/bin/checkov \
 && ln -s /opt/checkov/bin/checkov /usr/local/bin/checkov \
 && PYTHONHASHSEED=0 /opt/checkov/bin/python -m compileall -q -f --invalidation-mode unchecked-hash /opt/checkov/lib

# zizmor (R4.2, ADR-0023) audits GitHub Actions workflows. One package, a static
# binary in a musl wheel per architecture, pinned by hash in `requirements-zizmor.txt`
# and installed into its own environment with `--require-hashes`, the Checkov way.
COPY requirements-zizmor.txt /opt/zizmor-requirements.txt
RUN python3 -m venv --without-pip /opt/zizmor \
 && pip --python /opt/zizmor/bin/python install --no-cache-dir --no-deps --no-compile \
        --only-binary=:all: --require-hashes -r /opt/zizmor-requirements.txt \
 && test -x /opt/zizmor/bin/zizmor \
 && ln -s /opt/zizmor/bin/zizmor /usr/local/bin/zizmor

# pip out of the final image (the owner, 2026-10-25). The base's pip installed the two
# environments above and is used by nothing after them: valvur is copied in, and no Scanner
# calls pip. Yet it shipped, with six advisories (CVE-2025-8869, CVE-2026-1703, -3219,
# -6357, -8643, -13346). `tests/test_image_has_no_pip.py` holds that none comes back.
RUN rm -rf /usr/local/lib/python3.12/site-packages/pip /usr/local/lib/python3.12/site-packages/pip-*.dist-info \
 && rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.12

# Checkov ships an update checker that asks PyPI for the latest version at every
# start and caches the answer under `$HOME`. A scanner that phones home would break
# the central claim in ADR-0010, so it is switched off — by the variable this
# Checkov actually reads. From 23.4.1 to 28.2.1 the line here set
# `CHECKOV_DISABLE_UPDATE_CHECK`, which nothing in Checkov reads
# (`env_vars_config.py` reads `CKV_SKIP_PACKAGE_UPDATE_CHECK`), so the check ran
# at every start: under `--network=none` it waited 5.0 s for DNS to fail, profiled
# in 28.2.1, and on `full` it would have reached pypi.org. `HOME=/tmp` keeps its
# cache on the tmpfs, off the read-only root. `tests/test_checkov_startup.py` asks
# the installed Checkov's own configuration whether the skip is read.
ENV TRIVY_CACHE_DIR=/cache/trivy \
    PYTHONDONTWRITEBYTECODE=1 \
    CKV_SKIP_PACKAGE_UPDATE_CHECK=true \
    HOME=/tmp

# Our own rules, licensed with the project. Bundling the community registry would
# reintroduce exactly the licensing problem ADR-0004 exists to avoid.
COPY rules /opt/valvur-rules

# valvur's own Checks run in the container, like Scanners (ADR-0013), so the package
# ships in the image. Last content layer: check code changes rebuild only this.
COPY src/valvur /usr/local/lib/python3.12/site-packages/valvur

# The attribution the redistributed tools' licences ask for (28.3.5): the same
# file the repository carries at its root, at the path a reader of the image would
# look. A test holds it to every `FROM … AS` stage above, so a tool cannot arrive
# unattributed.
COPY NOTICE /usr/share/doc/valvur/NOTICE

# The image records what it was built from (22.C.1): a digest over exactly the
# files copied above and this Dockerfile, computed by the same module the host uses
# to check it. `scripts/check_image.py` and the e2e suite refuse a stale image with
# the rebuild command, instead of running yesterday's Checks against today's tests.
COPY Dockerfile /etc/valvur/Dockerfile
RUN python3 -m valvur.tree_hash --image > /etc/valvur/inputs.sha256 \
 && chmod 0444 /etc/valvur/inputs.sha256 \
 && PYTHONHASHSEED=0 python3 -m compileall -q -f --invalidation-mode unchecked-hash /usr/local/lib/python3.12/site-packages/valvur

# The image as a pipeline step (R8.1, D15): `valvur scan` run here has no runtime
# to start a Scan Container from, so it runs the same engine as a process in this
# container. `VALVUR_IN_IMAGE` tells it so; `valvur` is the CLI, as the wheel names it.
RUN printf '#!/bin/sh\nexec python3 -m valvur.cli "$@"\n' > /usr/local/bin/valvur \
 && chmod 0755 /usr/local/bin/valvur
ENV VALVUR_IN_IMAGE=1

# The Snapshot's landing (ADR-0022): a tmpfs made 1777 up to the shim's TMPFS_LIMIT,
# and past it a per-scan volume, which Docker's classic store initialises from this
# directory's owner and mode. The scan runs as the invoking user with every
# capability dropped, so it must be writable by anyone, sticky as /tmp is. Under
# WORKDIR alone it was 10001's and 755, and a large Snapshot could not be unpacked.
RUN mkdir -p /workspace && chmod 1777 /workspace
# `adduser` writes the day it ran into `/etc/shadow`, as the account's last password
# change: the one file, with Alpine's index, in which `v1.6.2` rebuilt a day later
# differed from the image published (R44.10). Blanked, which means no password ageing.
RUN adduser -D -u 10001 valvur \
 && sed -i -E 's/^(valvur:[^:]*):[0-9]+:/\1::/' /etc/shadow
USER 10001:10001
WORKDIR /workspace
# No ENTRYPOINT: the shim names a specific scanner binary per adapter, and a
# pipeline step names `valvur scan`.
