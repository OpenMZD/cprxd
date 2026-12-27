#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Single-source-of-truth ARMv7-A (Cortex-A9 + NEON) cross-build, ABI gate, layer packager,
# and 2-pass reproducibility verifier invoked identically by local dev, ci.yml, and release.yml.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd -P)"
# shellcheck source=cprxd-hook.env
source "$ROOT_DIR/scripts/cprxd-hook.env"

usage() {
    cat >&2 <<'EOF'
Usage: scripts/build-armhf.sh [OPTIONS]

Options:
  --out-dir <dir>    Output directory (default: dist; never host /tmp on macOS/Colima)
  --layer            Also build deterministic cprxd-layer-<version>.tar.zst inside Linux Docker
  --version <ver>    Layer version string (default: [workspace.package].version from Cargo.toml)
  --hook <path>      Local service hook file to stage inside --layer (verified strictly under --ci)
  --no-hook          Pack usr/bin/cprxd-only layer without fetching/embedding the optional service hook
  --clean            Bypass warm Docker target volume (build into ephemeral container /tmp)
  --repro            Run 2-pass independent clean builds (repro-alpha vs repro-beta) and cmp bit-exact
  --clippy           Also run strict ARMv7 clippy (default + --no-default-features, -D warnings)
  --ci               Fail-closed CI mode (hermetic container cache, strict pinned hook SHA-256 check)
  --offline          Pass --offline to Cargo (zero network calls; requires populated caches)
  -h, --help         Show this help text

Environment overrides:
  CPRXD_FEATURES     Comma-separated Cargo features (default: bluez-dbus,arm-neon; both required)
  CPRXD_DOCKER_IMAGE Override Docker image tag (default: cprxd-armhf:<sha256-12-of-Dockerfile.armhf>)
  SOURCE_DATE_EPOCH  Deterministic build timestamp (default: 0)
EOF
}

sha256_file() {
    local f="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$f" | awk '{print $1}'
    else
        shasum -a 256 "$f" | awk '{print $1}'
    fi
}

verify_sha256_sums() {
    local sums_file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c "$sums_file"
    else
        shasum -a 256 -c "$sums_file"
    fi
}

reject_darwin_tmp_path() {
    local flag="$1"
    local p="$2"
    if [ "$(uname -s)" = "Darwin" ]; then
        case "$p" in
            /tmp|/tmp/*|/private/tmp|/private/tmp/*)
                echo "ERROR: ${flag} ('${p}') resolves under macOS /tmp (/private/tmp), which Colima/Docker VMs cannot bind-mount from the host. Use --out-dir dist/... or a path under \$HOME instead." >&2
                exit 1
                ;;
        esac
        # Also resolve nearest existing ancestor before mkdir -p so symlinks into /private/tmp fail closed early
        local probe="$p"
        while [ ! -e "$probe" ] && [ "$probe" != "/" ] && [ "$probe" != "." ]; do
            probe="$(dirname "$probe")"
        done
        if [ -d "$probe" ]; then
            local resolved
            resolved="$(cd "$probe" && pwd -P)"
            case "$resolved" in
                /tmp|/tmp/*|/private/tmp|/private/tmp/*)
                    echo "ERROR: ${flag} ('${p}' -> '${resolved}') resolves under macOS /tmp (/private/tmp), which Colima/Docker VMs cannot bind-mount from the host. Use --out-dir dist/... or a path under \$HOME instead." >&2
                    exit 1
                    ;;
            esac
        fi
    fi
}

parse_workspace_version() {
    sed -n '/^\[workspace\.package\]/,/^\[/s/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
        "$ROOT_DIR/Cargo.toml" | head -n 1
}

OUT_DIR="$ROOT_DIR/dist"
DO_LAYER=0
VERSION=""
HOOK_ARG=""
NO_HOOK=0
DO_CLEAN=0
DO_REPRO=0
DO_CLIPPY=0
CI_MODE=0
OFFLINE="${CPRXD_OFFLINE:-0}"
FEATURES="${CPRXD_FEATURES:-bluez-dbus,arm-neon}"

while [ $# -gt 0 ]; do
    case "$1" in
        --out-dir)
            [ $# -ge 2 ] || { usage; exit 2; }
            OUT_DIR="$2"
            shift 2
            ;;
        --layer)
            DO_LAYER=1
            shift
            ;;
        --version)
            [ $# -ge 2 ] || { usage; exit 2; }
            VERSION="$2"
            shift 2
            ;;
        --hook)
            [ $# -ge 2 ] || { usage; exit 2; }
            HOOK_ARG="$2"
            shift 2
            ;;
        --no-hook)
            NO_HOOK=1
            shift
            ;;
        --clean)
            DO_CLEAN=1
            shift
            ;;
        --repro)
            DO_REPRO=1
            DO_CLEAN=1
            shift
            ;;
        --clippy)
            DO_CLIPPY=1
            shift
            ;;
        --ci)
            CI_MODE=1
            DO_CLEAN=1
            shift
            ;;
        --offline)
            OFFLINE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: unknown argument: $1" >&2
            usage
            exit 2
            ;;
    esac
done

if [ -n "$HOOK_ARG" ] && [ "$NO_HOOK" -eq 1 ]; then
    echo "ERROR: --hook and --no-hook are mutually exclusive" >&2
    exit 2
fi
if [ -n "$HOOK_ARG" ] && [ "$DO_LAYER" -eq 0 ]; then
    echo "ERROR: --hook requires --layer" >&2
    exit 2
fi
if [ "$NO_HOOK" -eq 1 ] && [ "$DO_LAYER" -eq 0 ]; then
    echo "ERROR: --no-hook requires --layer" >&2
    exit 2
fi

if [ -z "$VERSION" ]; then
    VERSION="$(parse_workspace_version)"
fi
if [ -z "$VERSION" ] || ! printf '%s' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
    echo "ERROR: invalid --version '$VERSION' (expected X.Y.Z[-prerelease])" >&2
    exit 1
fi

FEATURES_NORM=",$(printf '%s' "$FEATURES" | tr ' \t,' ',,,'),"
for req_feat in bluez-dbus arm-neon; do
    case "$FEATURES_NORM" in
        *,"${req_feat}",*) ;;
        *)
            echo "ERROR: CPRXD_FEATURES ('$FEATURES') MUST include '${req_feat}' for ARMv7 Linux cprxd builds!" >&2
            exit 1
            ;;
    esac
done

# Fail closed early on macOS/Colima if --out-dir targets host /tmp before touching the filesystem
reject_darwin_tmp_path "--out-dir" "$OUT_DIR"

# Resolve and verify optional service hook when --layer is requested without --no-hook
HOOK_ABS=""
if [ "$DO_LAYER" -eq 1 ] && [ "$NO_HOOK" -eq 0 ]; then
    if [ -n "$HOOK_ARG" ]; then
        if [ ! -f "$HOOK_ARG" ] || [ -L "$HOOK_ARG" ]; then
            echo "ERROR: --hook must be a regular non-symlink file: $HOOK_ARG" >&2
            exit 1
        fi
        HOOK_ABS="$(cd "$(dirname "$HOOK_ARG")" && pwd -P)/$(basename "$HOOK_ARG")"
        reject_darwin_tmp_path "--hook" "$HOOK_ABS"
        ACTUAL_HOOK_SHA="$(sha256_file "$HOOK_ABS")"
        if [ "$ACTUAL_HOOK_SHA" != "$CPRXD_HOOK_SHA256" ]; then
            if [ "$CI_MODE" -eq 1 ]; then
                echo "ERROR: service hook SHA-256 mismatch under --ci: expected $CPRXD_HOOK_SHA256, got $ACTUAL_HOOK_SHA" >&2
                exit 1
            fi
            echo "WARNING: custom --hook SHA-256 ($ACTUAL_HOOK_SHA) differs from pinned scripts/cprxd-hook.env ($CPRXD_HOOK_SHA256)" >&2
        fi
        sh -n "$HOOK_ABS"
    else
        CACHE_ROOT="${XDG_CACHE_HOME:-$HOME/.cache}/cprxd-build/hooks"
        reject_darwin_tmp_path "XDG_CACHE_HOME" "$CACHE_ROOT"
        mkdir -p "$CACHE_ROOT"
        CACHE_ROOT_ABS="$(cd "$CACHE_ROOT" && pwd -P)"
        reject_darwin_tmp_path "XDG_CACHE_HOME" "$CACHE_ROOT_ABS"
        HOOK_CACHED="${CACHE_ROOT_ABS}/${CPRXD_HOOK_SHA256}-cprxd.sh"
        if [ -f "$HOOK_CACHED" ] && [ ! -L "$HOOK_CACHED" ] \
            && [ "$(sha256_file "$HOOK_CACHED")" = "$CPRXD_HOOK_SHA256" ]; then
            HOOK_ABS="$HOOK_CACHED"
        else
            if [ "$OFFLINE" = "1" ]; then
                echo "ERROR: pinned service hook not cached at $HOOK_CACHED and --offline was set (pass --hook <path> or run once online)" >&2
                exit 1
            fi
            HOOK_URL="https://raw.githubusercontent.com/${CPRXD_HOOK_REPO}/${CPRXD_HOOK_REF}/${CPRXD_HOOK_PATH}"
            HOOK_TMP="${HOOK_CACHED}.tmp.$$"
            trap 'rm -f "$HOOK_TMP"' EXIT
            echo "Fetching pinned service hook from ${CPRXD_HOOK_REPO}@${CPRXD_HOOK_REF:0:12}..."
            curl -fsSL "$HOOK_URL" -o "$HOOK_TMP"
            ACTUAL_HOOK_SHA="$(sha256_file "$HOOK_TMP")"
            if [ "$ACTUAL_HOOK_SHA" != "$CPRXD_HOOK_SHA256" ]; then
                echo "ERROR: fetched service hook SHA-256 mismatch: expected $CPRXD_HOOK_SHA256, got $ACTUAL_HOOK_SHA" >&2
                exit 1
            fi
            sh -n "$HOOK_TMP"
            chmod 0755 "$HOOK_TMP"
            mv "$HOOK_TMP" "$HOOK_CACHED"
            trap - EXIT
            HOOK_ABS="$HOOK_CACHED"
        fi
    fi
fi

# Content-hashed Docker image tag derived from scripts/Dockerfile.armhf (zero stale :latest drift)
DOCKERFILE_SHA="$(sha256_file "$ROOT_DIR/scripts/Dockerfile.armhf" | cut -c1-12)"
IMAGE="${CPRXD_DOCKER_IMAGE:-cprxd-armhf:${DOCKERFILE_SHA}}"

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    echo "Building pinned ARMv7 cross-compile image ${IMAGE} from scripts/Dockerfile.armhf..."
    docker build -f "$ROOT_DIR/scripts/Dockerfile.armhf" -t "$IMAGE" "$ROOT_DIR/scripts"
fi

mkdir -p "$OUT_DIR"
OUT_ABS="$(cd "$OUT_DIR" && pwd -P)"
reject_darwin_tmp_path "--out-dir" "$OUT_ABS"

# Exclude --out-dir from /src tar copies if nested inside $ROOT_DIR
OUT_EXCLUDE_REL=""
case "$OUT_ABS" in
    "$ROOT_DIR"/*)
        OUT_EXCLUDE_REL="${OUT_ABS#"$ROOT_DIR"/}"
        ;;
esac

DOCKER_ARGS=(
    run --rm
    -v "${ROOT_DIR}:/src:ro"
    -v "${OUT_ABS}:/out"
    -e "HOST_UID=$(id -u)"
    -e "HOST_GID=$(id -g)"
    -e "CPRXD_FEATURES=${FEATURES}"
    -e "CPRXD_OFFLINE=${OFFLINE}"
    -e "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}"
    -e "RELEASE_VERSION=${VERSION}"
    -e "DO_LAYER=${DO_LAYER}"
    -e "DO_REPRO=${DO_REPRO}"
    -e "DO_CLEAN=${DO_CLEAN}"
    -e "DO_CLIPPY=${DO_CLIPPY}"
    -e "CI_MODE=${CI_MODE}"
    -e "OUT_EXCLUDE_REL=${OUT_EXCLUDE_REL}"
    -e "HOOK_DEST=${CPRXD_HOOK_DEST}"
    -e "HOOK_MODE=${CPRXD_HOOK_MODE}"
)

if [ -n "$HOOK_ABS" ]; then
    DOCKER_ARGS+=(-v "${HOOK_ABS}:/hook/cprxd.sh:ro" -e "HAS_HOOK=1")
else
    DOCKER_ARGS+=(-e "HAS_HOOK=0")
fi

# Colima-safe named Docker volumes for fast local builds; hermetic container storage under --ci
if [ "$CI_MODE" -eq 0 ]; then
    DOCKER_ARGS+=(
        -v "mzd-cargo-registry:/usr/local/cargo/registry"
        -v "mzd-cargo-git:/usr/local/cargo/git"
    )
    if [ "$DO_CLEAN" -eq 0 ]; then
        DOCKER_ARGS+=(-v "cprxd-cargo-target-armhf:/cache/target")
    fi
fi

docker "${DOCKER_ARGS[@]}" "$IMAGE" bash -euo pipefail -c '
export TZ=UTC LC_ALL=C CARGO_INCREMENTAL=0
TARGET_TRIPLE="armv7-unknown-linux-gnueabihf"

if [ "$CI_MODE" -eq 1 ]; then
    export CARGO_HOME=/tmp/cargo-cache
    mkdir -p "$CARGO_HOME"
fi

if [ "$DO_CLEAN" -eq 1 ]; then
    export CARGO_TARGET_DIR=/tmp/clean-target
else
    export CARGO_TARGET_DIR=/cache/target
fi

if [ "$DO_CLIPPY" -eq 1 ]; then
    CLIPPY_OFFLINE=()
    if [ "$CPRXD_OFFLINE" = "1" ]; then
        CLIPPY_OFFLINE+=(--offline)
    fi
    (
        cd /src
        cargo clippy --locked "${CLIPPY_OFFLINE[@]+"${CLIPPY_OFFLINE[@]}"}" --target "$TARGET_TRIPLE" \
            -p cprxd --all-targets --features "$CPRXD_FEATURES" -- -D warnings
        cargo clippy --locked "${CLIPPY_OFFLINE[@]+"${CLIPPY_OFFLINE[@]}"}" --target "$TARGET_TRIPLE" \
            -p cprxd --no-default-features --all-targets --features "$CPRXD_FEATURES" -- -D warnings
    )
fi

pack_layer_if_requested() {
    local src_root="$1"
    local bin_path="$2"
    local out_layer="$3"
    local extra_args=()
    if [ "$HAS_HOOK" -eq 1 ]; then
        extra_args+=(--extra "${HOOK_DEST}:${HOOK_MODE}=/hook/cprxd.sh")
    fi
    "${src_root}/scripts/package-layer.sh" \
        --bin "$bin_path" \
        --out "$out_layer" \
        "${extra_args[@]+"${extra_args[@]}"}"
}

copy_clean_src() {
    local dest="$1"
    mkdir -p "$dest"
    local excludes=(
        --exclude=./.git
        --exclude=./target
        --exclude=./target-armhf
        --exclude=./dist
        --exclude=./_mzd_hook
        --exclude=./release-assets
    )
    if [ -n "$OUT_EXCLUDE_REL" ]; then
        excludes+=(--exclude="./${OUT_EXCLUDE_REL}")
    fi
    tar -C /src "${excludes[@]}" -cf - . | tar -C "$dest" -xf -
}

LAYER_NAME="cprxd-layer-${RELEASE_VERSION}.tar.zst"

if [ "$DO_REPRO" -eq 1 ]; then
    if [ "$CPRXD_OFFLINE" != "1" ]; then
        copy_clean_src /tmp/fetch-src
        (cd /tmp/fetch-src && cargo fetch --locked)
        rm -rf /tmp/fetch-src
    fi

    build_and_pack() {
        local label="$1"
        local src_dir="$2"
        local tgt_dir="$3"
        local dist_dir="$4"
        echo "=== Reproducible Build Pass: ${label} (src=${src_dir}) ==="
        mkdir -p "$tgt_dir" "$dist_dir"
        copy_clean_src "$src_dir"
        CARGO_TARGET_DIR="$tgt_dir" CPRXD_OFFLINE=1 \
            "${src_dir}/scripts/build-armhf-repro.sh" "${dist_dir}/cprxd-armhf"
        if [ "$DO_LAYER" -eq 1 ]; then
            pack_layer_if_requested "$src_dir" "${dist_dir}/cprxd-armhf" "${dist_dir}/${LAYER_NAME}"
        fi
    }

    build_and_pack "build-1" /tmp/repro-alpha/cprxd /tmp/tgt-alpha /tmp/dist-1
    build_and_pack "build-2" /tmp/repro-beta-independent-verify/cprxd /tmp/tgt-beta /tmp/dist-2

    echo "=== Reproducibility Verification (Build 1 vs Build 2) ==="
    sha256sum /tmp/dist-1/cprxd-armhf /tmp/dist-2/cprxd-armhf
    cmp /tmp/dist-1/cprxd-armhf /tmp/dist-2/cprxd-armhf
    if [ "$DO_LAYER" -eq 1 ]; then
        sha256sum "/tmp/dist-1/${LAYER_NAME}" "/tmp/dist-2/${LAYER_NAME}"
        cmp "/tmp/dist-1/${LAYER_NAME}" "/tmp/dist-2/${LAYER_NAME}"
    fi
    echo "REPRODUCIBILITY GATE: PASS (byte-for-byte identical outputs)"

    cp /tmp/dist-1/cprxd-armhf /out/cprxd-armhf
    chmod 0755 /out/cprxd-armhf
    if [ "$DO_LAYER" -eq 1 ]; then
        cp "/tmp/dist-1/${LAYER_NAME}" "/out/${LAYER_NAME}"
        chmod 0644 "/out/${LAYER_NAME}"
    fi
else
    /src/scripts/build-armhf-repro.sh /out/cprxd-armhf
    chmod 0755 /out/cprxd-armhf
    if [ "$DO_LAYER" -eq 1 ]; then
        pack_layer_if_requested /src /out/cprxd-armhf "/out/${LAYER_NAME}"
        chmod 0644 "/out/${LAYER_NAME}"
    fi
fi

OUT_FILES=(cprxd-armhf)
if [ "$DO_LAYER" -eq 1 ]; then
    OUT_FILES+=("$LAYER_NAME")
fi

(
    cd /out
    LC_ALL=C sha256sum "${OUT_FILES[@]}" > SHA256SUMS.armhf
    sha256sum -c SHA256SUMS.armhf
)
chmod 0644 /out/SHA256SUMS.armhf

if [ -n "${HOST_UID:-}" ] && [ -n "${HOST_GID:-}" ] && [ "$(id -u)" -eq 0 ]; then
    CHOWN_PATHS=(/out/cprxd-armhf /out/SHA256SUMS.armhf)
    if [ "$DO_LAYER" -eq 1 ]; then
        CHOWN_PATHS+=("/out/${LAYER_NAME}")
    fi
    chown "${HOST_UID}:${HOST_GID}" "${CHOWN_PATHS[@]}" 2>/dev/null || true
fi
'

# Host-side fail-closed verification that Docker VM bind mount actually delivered all expected outputs
HOST_EXPECTED=("$OUT_ABS/cprxd-armhf" "$OUT_ABS/SHA256SUMS.armhf")
if [ "$DO_LAYER" -eq 1 ]; then
    HOST_EXPECTED+=("$OUT_ABS/cprxd-layer-${VERSION}.tar.zst")
fi
for host_f in "${HOST_EXPECTED[@]}"; do
    if [ ! -f "$host_f" ] || [ -L "$host_f" ] || [ ! -s "$host_f" ]; then
        echo "ERROR: expected host build output missing or empty after Docker build: $host_f (check Docker VM bind mount visibility)" >&2
        exit 1
    fi
done
(
    cd "$OUT_ABS"
    verify_sha256_sums SHA256SUMS.armhf
)
