#!/usr/bin/env bash
# Names looked up by musl (static), glibc and, if there is a go, Go's own resolver through sentry-gw, in
# namespaces of its own; needs no root. GATEWAY=PATH takes another build of sentry-gw. Needs the target
# x86_64-unknown-linux-musl of rustup.
set -euo pipefail
cd "$(dirname "$0")"; dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
rustc +1.100.0 -O --target x86_64-unknown-linux-musl -o "$dir/musl" lookup.rs
rustc +1.100.0 -O -o "$dir/glibc" lookup.rs
if command -v go >/dev/null; then CGO_ENABLED=0 go build -o "$dir/go" lookup.go; go version; fi
file "$dir"/* | cut -c1-160 | sed "s|$dir/||"
export CLIENTS="$dir"; touch "$dir/resolv.conf"
cargo +1.100.0 test -q -p sentry-gw --locked --test gateway --no-run
# shellcheck disable=SC2016
unshare -rnm bash -euc 'ip link set lo up; mount --bind "$CLIENTS/resolv.conf" "$(readlink -f /etc/resolv.conf)"
  cargo +1.100.0 test -q -p sentry-gw --locked --offline --test gateway -- --ignored --nocapture clients_get'
