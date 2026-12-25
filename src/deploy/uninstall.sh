#!/usr/bin/env bash
# Takes virtax-sentry off this node, with its policies, counters and API key: uninstall.sh [--force]
#   --force  also while machines are armed. Their egress in virtax may be open, and nothing filters it then.
set -euo pipefail
die() { echo "uninstall.sh: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "must run as root"
case ${1:-} in "") force= ;; --force) force=yes ;; *) die "unknown option $1" ;; esac
pins=(/sys/fs/bpf/virtax-sentry /sys/fs/bpf/virtax-sentry-v2)

if [ -z "$force" ] && { [ -e /etc/systemd/system/sentryd.service ] || [ -n "$(find "${pins[@]}" -name 'if_*' -print -quit 2>/dev/null)" ]; }; then
  rows=$(sentryctl --json status) || die "sentryd does not say which machines are armed; --force goes on without that"
  # It fails for reasons of its own, too; only what it says counts here.
  checks=$(sentryctl --json doctor 2>/dev/null) || true
  # Only a row that is watched and has no policy loses nothing. An empty state is an old sentryd's: unknown.
  armed=$(printf '[%s,%s]' "$rows" "${checks:-null}" | python3 -I -c '
import json, sys
status, doctor = json.load(sys.stdin)
for vm in status["vms"]:
    if not vm.get("machine_id") and not vm.get("policy") and (vm.get("net") or "").startswith("routed network"):
        print(ascii("uninstall.sh: %s is on a routed network and was never guarded" % vm["vm_ip"]), file=sys.stderr)
    elif vm.get("policy") or vm.get("state") != "observe":
        print(ascii("%s/%s %s: policy %s, state %s" % (vm.get("machine_id"), vm.get("net"), vm["vm_ip"], vm.get("policy"), vm.get("state") or "unknown")))
away = [f["detail"] for f in (doctor or {"found": []})["found"] if f["what"] == "armed_without_tap"]
for detail in filter(None, away):
    print(ascii("without a TAP: " + detail))
if not away:
    print("uninstall.sh: stopped and hibernated machines were NOT checked: an armed one comes back unfiltered", file=sys.stderr)
') || die "cannot read what sentryctl says; --force goes on without that"
  if [ -n "$armed" ]; then
    echo "$armed" >&2
    die "machines are armed, or may be: close their egress (vx machine egress --none -- MACHINE NET) and disarm them, or use --force"
  fi
fi

for unit in virtax-sentry-boot sentryd virtax-sentry-registry; do
  systemctl disable --now --quiet $unit 2>/dev/null || true
  systemctl reset-failed $unit 2>/dev/null || true
  rm -rf /etc/systemd/system/$unit.service /etc/systemd/system/$unit.service.d
done
systemctl daemon-reload
nft delete table inet virtax-sentry-boot 2>/dev/null || true
# Removing a link's pin detaches it. Exit gate and egress go first: they drop what no ingress program has marked. Ingress needs the maps, so those go last.
for dir in "${pins[@]}"; do rm -rf "$dir"/gate* "$dir"/egress "$dir"/ingress "$dir"; done
rm -f /usr/local/bin/{sentryd,sentryctl,sentry-peek,sentry-gw,sentry-proof}
rm -rf /usr/local/lib/virtax-sentry /etc/virtax-sentry /var/lib/virtax-sentry /run/virtax-sentry
if id -u virtax-sentry-gw >/dev/null 2>&1; then
  userdel virtax-sentry-gw 2>/dev/null || echo "the user virtax-sentry-gw stays: sentry-gw still runs as it"
fi
echo "removed. Machines whose egress in virtax is open reach everything now. Take the sentry-gw block out of cluster.toml and run virtax-install up again."
