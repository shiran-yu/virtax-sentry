#!/usr/bin/env bash
# Builds the bench's own programs, packs the reference as an image and serves it on this host's address, port 5001.
set -euo pipefail
cd "$(dirname "$0")/.."
ip=$(ip route get 1.1.1.1 | sed -n 's/.* src \([^ ]*\).*/\1/p'); store=$HOME/bench-store
# Built here so that they do not depend on the build under test.
rustup toolchain install 1.100.0 --profile minimal -t x86_64-unknown-linux-musl --no-self-update >/dev/null 2>&1
CARGO_TARGET_DIR=$PWD/target-bench cargo +1.100.0 build -q --release --locked --target x86_64-unknown-linux-musl --manifest-path tests/bench/splice/Cargo.toml
cp target-bench/x86_64-unknown-linux-musl/release/bench-{splice,load} bin/; sha256sum bin/bench-*
python3 src/deploy/oci-push.py pack --store "$store" --bin bin/bench-splice --name bench-splice --repo virtax-sentry/bench-splice
nohup python3 src/deploy/oci-push.py serve --store "$store" --bind "$ip" --port 5001 > registry.log 2>&1 &
curl -fsS --retry 20 --retry-delay 1 --retry-connrefused "http://$ip:5001/v2/" && echo " registry up"
