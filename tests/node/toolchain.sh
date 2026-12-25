#!/usr/bin/env bash
# What build-all.sh needs, at the versions virtax itself pins: Rust 1.100, an eBPF nightly and bpf-linker, for the calling user.
set -euo pipefail
export PATH=$PATH:$HOME/.cargo/bin; mkdir -p ~/.cargo/bin
sudo apt-get update -qq; sudo apt-get install -y -qq gcc curl musl-tools zstd >/dev/null
command -v rustup >/dev/null || sudo apt-get install -y -qq rustup >/dev/null
rustup toolchain install 1.100.0 --profile minimal -c clippy -t x86_64-unknown-linux-musl --no-self-update
rustup toolchain install nightly-2026-11-26 --profile minimal -c rust-src --no-self-update
t=$(mktemp -d)
curl -fsSL -o "$t/l.tar.zst" https://github.com/aya-rs/bpf-linker/releases/download/v0.13.0/bpf-linker-x86_64-unknown-linux-musl.tar.zst
tar --zstd -xf "$t/l.tar.zst" -C "$t"
echo "$(cat "$(dirname "$0")/bpf-linker.sha256")  $(find "$t" -name bpf-linker -type f)" | sha256sum -c
install -m 755 "$(find "$t" -name bpf-linker -type f)" ~/.cargo/bin/bpf-linker
bpf-linker --version
