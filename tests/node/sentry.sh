#!/usr/bin/env bash
# Installs sentry on the cluster of cluster.sh just as the README says, and asks doctor: sentry.sh BIN_DIR
# If BIN_DIR has a folder deploy, as made from a release archive, that one installs it.
set -euo pipefail
bin=$(realpath "$1"); cd "$(dirname "$0")/../.."; . ~/virtax-one/env
deploy=src/deploy; [ ! -d "$bin/deploy" ] || deploy=$bin/deploy; echo "installs with $deploy"
sudo "$deploy/install.sh" --node "$VIRTAX_API" --key-file ~/virtax-one/.virtax-state/api-key --bin "$bin"
[ ! -f "$bin/sentry-proof" ] || sudo install -m 0755 "$bin/sentry-proof" /usr/local/bin/
sed "s|<WORKER_HOST_IP>|$VIRTAX_API|g" "$deploy/cluster-services.toml.snippet" >> ~/virtax-one/cluster.toml
(cd ~/virtax-one; time ./virtax-install up cluster.toml)
vx host-service list
rc=0; sudo sentryctl doctor || rc=$?; echo "doctor ends with $rc"; [ $rc = 0 ] || echo "::warning::sentryctl doctor ends with $rc after the install"
