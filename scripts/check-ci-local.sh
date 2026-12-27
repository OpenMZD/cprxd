#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Single zero-drift local entrypoint mirroring .github/workflows/ci.yml checks.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$ROOT_DIR"

usage() {
    cat >&2 <<'EOF'
Usage: scripts/check-ci-local.sh [--docker-linux] [--armhf]

Runs the exact .github/workflows/ci.yml verification sequence locally:
  1. ./scripts/check-hygiene.sh
  2. ./scripts/check-structure.sh
  3. cargo fmt --all -- --check
  4. cargo clippy (--workspace, --no-default-features, and bluez-dbus on Linux)
  5. cargo test (--workspace, --no-default-features, and bluez-dbus on Linux)

Options:
  --docker-linux  Also run the full Linux Bookworm clippy + test matrix (including bluez-dbus) in Docker
  --armhf         Also run ARMv7 cross-clippy, reproducible build, ABI gate, and layer smoke check
  -h, --help      Show this help text
EOF
}

RUN_DOCKER_LINUX=0
RUN_ARMHF=0

while [ $# -gt 0 ]; do
    case "$1" in
        --docker-linux)
            RUN_DOCKER_LINUX=1
            shift
            ;;
        --armhf)
            RUN_ARMHF=1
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

echo "=== [1/5] Clean-Room, SPDX, Privacy & Static Hygiene Gate ==="
./scripts/check-hygiene.sh

echo "=== [2/5] Structural Complexity & Monotonic Ratchet Gate ==="
./scripts/check-structure.sh

echo "=== [3/5] Rust Formatting ==="
cargo fmt --all -- --check

echo "=== [4/5] Strict Clippy Matrix ==="
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --locked -p cprxd --no-default-features --all-targets -- -D warnings

HAS_LINUX_DBUS=0
if [ "$(uname -s)" = "Linux" ] && command -v pkg-config >/dev/null 2>&1 && pkg-config --exists dbus-1; then
    HAS_LINUX_DBUS=1
    cargo clippy --locked -p cprx-iap2 -p cprxd --all-targets --features bluez-dbus -- -D warnings
fi

echo "=== [5/5] Workspace Test Suite ==="
cargo test --workspace --locked
cargo test --locked -p cprxd --no-default-features
if [ "$HAS_LINUX_DBUS" -eq 1 ]; then
    cargo test --locked -p cprx-iap2 -p cprxd --features bluez-dbus
else
    echo "NOTE: host lacks Linux libdbus-1-dev; pass --docker-linux to run the Linux bluez-dbus matrix locally."
fi

if [ "$RUN_DOCKER_LINUX" -eq 1 ]; then
    echo "=== [Bonus] Linux Bookworm Docker Matrix (default + no-default + bluez-dbus) ==="
    if command -v sha256sum >/dev/null 2>&1; then
        DF_SHA="$(sha256sum "$ROOT_DIR/scripts/Dockerfile.armhf" | cut -c1-12)"
    else
        DF_SHA="$(shasum -a 256 "$ROOT_DIR/scripts/Dockerfile.armhf" | cut -c1-12)"
    fi
    IMG="${CPRXD_DOCKER_IMAGE:-cprxd-armhf:${DF_SHA}}"
    if ! docker image inspect "$IMG" >/dev/null 2>&1; then
        docker build -f "$ROOT_DIR/scripts/Dockerfile.armhf" -t "$IMG" "$ROOT_DIR/scripts"
    fi
    docker run --rm \
        -v "$ROOT_DIR:/src:ro" \
        -v mzd-cargo-registry:/usr/local/cargo/registry \
        -v mzd-cargo-git:/usr/local/cargo/git \
        "$IMG" bash -euo pipefail -c '
            export CARGO_TARGET_DIR=/tmp/linux-check-target
            export DEBIAN_FRONTEND=noninteractive
            apt-get update -qq && apt-get install -y -qq --no-install-recommends libdbus-1-dev >/dev/null
            unset PKG_CONFIG_PATH PKG_CONFIG_ALLOW_CROSS
            cd /src
            cargo clippy --workspace --all-targets --locked -- -D warnings
            cargo clippy --locked -p cprxd --no-default-features --all-targets -- -D warnings
            cargo clippy --locked -p cprx-iap2 -p cprxd --all-targets --features bluez-dbus -- -D warnings
            cargo test --workspace --locked
            cargo test --locked -p cprxd --no-default-features
            cargo test --locked -p cprx-iap2 -p cprxd --features bluez-dbus
        '
fi

if [ "$RUN_ARMHF" -eq 1 ]; then
    echo "=== [Bonus] ARMv7 Cross-Clippy, Build, ABI Gate & Layer Smoke Check ==="
    ./scripts/build-armhf.sh --clippy --layer --no-hook --out-dir "$ROOT_DIR/dist/ci-local-armhf"
fi

echo "LOCAL CI CHECK: PASS"
