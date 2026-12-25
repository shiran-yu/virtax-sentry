#!/usr/bin/env bash
# A one-node virtax cluster on this host from the stock release: cluster.sh   (user with sudo without a password, Ubuntu 26.04, /dev/kvm)
# FOR A THROWAWAY HOST: installs packages, opens /dev/kvm to every user, sets rp_filter to 2, stops Docker, opens the firewall's FORWARD chain, lets this user log in to itself over ssh, and with
# MAKE_ROOM=yes deletes the hosted runner's preinstalled SDKs. The cluster is in ~/virtax-one; its `env` sets up `vx`.
set -euo pipefail
VERSION=${VIRTAX_VERSION:-0.1.21}; DIR=$HOME/virtax-one; REL=https://storage.googleapis.com/virtax-releases
NIC=$(ip route get 1.1.1.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p'); IP=$(ip route get 1.1.1.1 | sed -n 's/.* src \([^ ]*\).*/\1/p')
free() { df --output=avail / | tail -1; }

echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
sudo udevadm control --reload-rules; sudo udevadm trigger --name-match=kvm; sudo udevadm settle
[ -w /dev/kvm ] || { echo "no /dev/kvm here" >&2; exit 1; }
# virtax holds a disk's writes while its worker has under 20 GiB free, and a machine then waits for ever. A runner starts with about 14.
if [ "${MAKE_ROOM:-}" = yes ]; then
  for d in /usr/local/lib/android /usr/share/dotnet /opt/hostedtoolcache/CodeQL /opt/ghc /usr/local/.ghcup /usr/share/swift /usr/local/share/powershell /opt/hostedtoolcache /opt/az; do
    [ "$(free)" -ge $((28 << 20)) ] && break; sudo rm -rf "$d"; done
fi
[ "$(free)" -ge $((24 << 20)) ] || { echo "only $(($(free) >> 20)) GiB free, virtax needs more than 20" >&2; exit 1; }

# The installer reaches the host over ssh, itself included.
sudo apt-get update -qq
sudo apt-get install -y -qq openssh-server jq tcpdump dnsutils nftables ethtool clang "linux-tools-$(uname -r)" >/dev/null
command -v go >/dev/null || sudo apt-get install -y -qq golang-go >/dev/null     # for tests/live/u3-hello.sh
sudo systemctl start ssh; mkdir -p ~/.ssh; chmod 700 ~/.ssh
[ -f ~/.ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519
cat ~/.ssh/id_ed25519.pub >> ~/.ssh/authorized_keys; chmod 600 ~/.ssh/authorized_keys; chmod go-w ~
ssh-keyscan -H "$IP" >> ~/.ssh/known_hosts 2>/dev/null; ssh "$USER@$IP" 'sudo -n true'
# Docker sets FORWARD to DROP, which would swallow the machines' traffic.
sudo systemctl stop docker.socket docker containerd 2>/dev/null || true
sudo iptables -P FORWARD ACCEPT; sudo sysctl -qw net.ipv4.conf.all.rp_filter=2

mkdir -p "$DIR"; cd "$DIR"
curl -fsSL --retry 3 --retry-all-errors -o virtax-install "$REL/releases/$VERSION/virtax-install-linux-x86_64"; chmod +x virtax-install
curl -fsSL "$REL/install-vx.sh" | VIRTAX_VERSION=$VERSION sh; export PATH=$HOME/.local/bin:$PATH
cat > cluster.toml <<TOML
[release]
url = "$REL"
version = "$VERSION"

[cluster]
ssh = "$USER@$IP"
at = "$IP"
name_servers = ["1.1.1.1", "8.8.8.8"]

[[cluster.ranges]]
name = "ports"
use = "ports"
blocks = ["$IP/32"]
only = [{ from = 30000, to = 32767 }]

[[cluster.ranges]]
name = "hosts"
use = "hosts"
blocks = ["$IP/32"]

[cluster.worker]
outside = "$NIC"

[[control]]
name = "ctl-0"

[[worker]]
name = "worker-0"

[worker.storage.pools.local]
file = "/var/lib/virtax/pool.img"
size = "16GiB"

[[ingress]]
name = "ingress-0"
addresses = ["$IP"]
TOML
time ./virtax-install up cluster.toml
printf 'export PATH=%s/.local/bin:$PATH\nexport VIRTAX_API=%s\nexport VIRTAX_API_KEY=$(cat %s/.virtax-state/api-key)\n' "$HOME" "$IP" "$DIR" > env
. ./env; vx node list
