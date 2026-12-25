#!/usr/bin/env bash
# Installs sentry from bin/ as the machine proofs do, that is as the README says. It asks the bench's name server, as every arm does.
set -euo pipefail
cd "$(dirname "$0")/.."; deploy=src/deploy; [ ! -d bin/deploy ] || deploy=bin/deploy     # as sentry.sh chooses
snippet=$deploy/cluster-services.toml.snippet
sed -i 's|"1\.1\.1\.1:53"|"198.51.100.53:53"|' $snippet; grep -q '^upstream_dns = "198.51.100.53:53"' $snippet
tests/node/sentry.sh bin
