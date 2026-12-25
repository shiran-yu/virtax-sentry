#!/usr/bin/env bash
# Installs or upgrades virtax-sentry on a worker node: install.sh --node IP --key-file FILE [--bin DIR]
#   --node      an address of this host, as `ip -4 addr` shows it; virtax-control has to answer there on port 7400
#   --key-file  an API key of the cluster (it is copied, readable by root only)
#   --bin       what build-all.sh made; by default target/dist of a clone; in a release give --bin bin
# uninstall.sh takes all of it away again.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd); bin=$here/../../target/dist; node=; key=
die() { echo "install.sh: $*" >&2; exit 1; }
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || die "$1 needs a value"
  case $1 in --node) node=$2 ;; --key-file) key=$2 ;; --bin) bin=$2 ;; *) die "unknown option $1" ;; esac; shift 2
done
[ "$(id -u)" = 0 ] || die "must run as root"
[[ $node =~ ^[0-9]+(\.[0-9]+){3}$ ]] || die "--node needs this node's IPv4 address"
[[ $(ip -4 -o addr) == *" inet $node"[/\ ]* ]] || die "--node $node is no address of this host: take one that 'ip -4 addr' shows"
[ -s "$key" ] || die "--key-file needs a file with an API key"
# Everything is checked before anything is changed. Without nft the hold after a boot would be missing, with no sign of it.
for t in python3 nft; do command -v $t >/dev/null || die "$t is missing"; done
for f in sentryd sentryctl sentry-peek sentry-ebpf sentry-gw; do
  [ -f "$bin/$f" ] || die "$bin/$f is missing: give --bin (--bin bin in a release), or run build-all.sh in a clone"
done

lib=/usr/local/lib/virtax-sentry
install -d -m 0755 "$lib" /etc/virtax-sentry
# A running binary cannot be written to, so a new file takes its place.
put() { install -m "$1" "$2" "$3.new"; mv -f "$3.new" "$3"; }
put 0644 "$bin/sentry-ebpf" "$lib/sentry-ebpf"
put 0755 "$here/oci-push.py" "$lib/oci-push.py"
put 0755 "$bin/sentryd" /usr/local/bin/sentryd
put 0755 "$bin/sentryctl" /usr/local/bin/sentryctl
put 0755 "$bin/sentry-peek" /usr/local/bin/sentry-peek
put 0600 "$key" /etc/virtax-sentry/api-key
# Only the first time: sentryd goes on with the policies of a deleted file, and the example would take their place.
[ -e /etc/virtax-sentry/policies.toml ] || [ -e /var/lib/virtax-sentry/state.json ] || put 0644 "$here/policies.toml" /etc/virtax-sentry/policies.toml
rm -rf "$lib/images"
image=$(python3 -I "$lib/oci-push.py" pack --store "$lib/images" --bin "$bin/sentry-gw" --name sentry-gw --repo virtax-sentry/sentry-gw)
chmod -R a+rX,go-w "$lib/images"
# The worker would make this user when it first starts sentry-gw; sentryd looks for it before that.
id -u virtax-sentry-gw >/dev/null 2>&1 ||
  useradd --system --no-create-home --user-group --shell /usr/sbin/nologin virtax-sentry-gw
for unit in sentryd virtax-sentry-registry; do
  sed "s|<WORKER_HOST_IP>|$node|g" "$here/$unit.service" > /etc/systemd/system/$unit.service
done
put 0644 "$here/virtax-sentry-boot.service" /etc/systemd/system/virtax-sentry-boot.service
systemctl daemon-reload
# The boot unit is enabled and not started: it is for the next boot of the host.
systemctl enable --quiet sentryd virtax-sentry-registry virtax-sentry-boot
# The links stay pinned meanwhile, so no TAP is without sentry during an upgrade.
systemctl restart virtax-sentry-registry sentryd

for _ in $(seq 50); do sentryctl status 2>/dev/null && break; sleep 0.2; done
sentryctl status >/dev/null || { journalctl -u sentryd -n 20 --no-pager >&2; die "sentryd does not answer"; }

# The unit counts as started even if the port is taken, and somebody else may answer there.
served() {
  python3 -I -c 'import hashlib, http.client, sys
c = http.client.HTTPConnection(sys.argv[1], 5000, timeout=2); c.request("GET", "/v2/virtax-sentry/sentry-gw/manifests/0.1.0")
sys.exit("sha256:" + hashlib.sha256(c.getresponse().read()).hexdigest() != sys.argv[2])' "$node" "${image#*@}" 2>/dev/null
}
for _ in $(seq 50); do served && break; sleep 0.2; done
served || {
  journalctl -u virtax-sentry-registry -n 20 --no-pager >&2
  die "$node:5000 does not serve the image of sentry-gw just packed. sentryd runs. Free the port, then run install.sh again"
}
# The worker compares images only when it starts itself, but it starts an ended sentry-gw again within seconds, with the new one.
if pkill -u virtax-sentry-gw -x sentry-gw; then echo "ended the old sentry-gw: machines cannot look up names until the worker has started the new one"; fi
echo "installed. Next: the block of $here/cluster-services.toml.snippet in cluster.toml, then sentryctl doctor"
