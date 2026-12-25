#!/usr/bin/env bash
# Builds everything with the committed lock files and puts it into $CARGO_TARGET_DIR/dist:
#   sentry-ebpf (tcx programs), and as static musl binaries sentryd, sentryctl, sentry-gw,
#   sentry-proof, sentry-peek. Needs bpf-linker 0.13.0 and the two toolchains below.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export PATH="$PATH:$HOME/.cargo/bin"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"

RUST_NIGHTLY="${RUST_NIGHTLY:-nightly-2026-11-26}"
RUST_STABLE="${RUST_STABLE:-1.100.0}"
BINARIES=(sentryd sentryctl sentry-gw sentry-proof sentry-peek)
command -v bpf-linker >/dev/null || { echo "bpf-linker is missing: cargo install bpf-linker --version 0.13.0 --locked" >&2; exit 1; }

echo "==> Building sentry-ebpf (bpfel-unknown-none, toolchain=+$RUST_NIGHTLY)"
(cd "$ROOT/src/sentry-ebpf" && cargo +"$RUST_NIGHTLY" build --release --locked)

echo "==> Building static musl userspace binaries (toolchain=+$RUST_STABLE)"
(cd "$ROOT/src" && cargo +"$RUST_STABLE" build --release --locked --target x86_64-unknown-linux-musl \
  "${BINARIES[@]/#/-p}")

dist="$CARGO_TARGET_DIR/dist"
rm -rf "$dist"; mkdir -p "$dist"
cp "$CARGO_TARGET_DIR/bpfel-unknown-none/release/sentry-ebpf" "$dist/"
for b in "${BINARIES[@]}"; do cp "$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/release/$b" "$dist/"; done
echo "==> Ready for install.sh:"
(cd "$dist" && sha256sum -- *)
