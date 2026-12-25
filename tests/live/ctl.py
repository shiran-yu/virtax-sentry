"""Root on the node. Speaks to sentryd's control socket in the old and in the new protocol, so that one script tests
an old and a new build. Prints JSON.
  ctl.py arm MACHINE IP NET NAME,NAME [port=4433/udp] [tx=BYTES] [rx=BYTES] [rate=BYTES_PER_S] [action=egress_none]
  ctl.py grant IP MACHINE ADDRESS TTL [NAME]     what sentry-gw does after a lookup, for servers of ours without a public name
  ctl.py row IP | drops IP | grants IP | reset MACHINE IP | node | raw JSON
  ctl.py nobody                                  what sentry dropped without knowing the machine: {reason: packets}, new builds only"""
import json, os, socket, struct, subprocess, sys, tomllib

SOCK, OLD, NEW = "/run/virtax-sentry/ctrl.sock", "/sys/fs/bpf/virtax-sentry", "/sys/fs/bpf/virtax-sentry-v2"
MOST = 1 << 32


def ask(**request):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(25); s.connect(SOCK); s.sendall(json.dumps(request).encode() + b"\n")
        with s.makefile() as f: return json.loads(f.readline() or '{"status": "error", "error": "no answer"}')


def rows():
    a = ask(op="get_status")
    if a["status"] != "status": raise SystemExit(json.dumps(a))
    return a


def row(ip):
    """The row of a machine with the same words for both protocols."""
    for r in rows()["vms"]:
        if r["vm_ip"] != ip: continue
        new = bool(r.get("state"))
        drops = r.get("drops") or {k: r[k] for k in ("drops_policy", "drops_quota", "drops_dns", "drops_sni") if r.get(k)}
        b = r.get("budget") or {}
        return dict(vm_ip=ip, ifindex=r["ifindex"], machine=r.get("machine_id"), new=new, vid=r.get("vid", 0), epoch=r.get("epoch", 0),
                    enforced=r["state"] == "enforce" if new else r["policy_id"] > 0 and r["flags"] == 31,
                    state=r["state"] if new else f"policy {r['policy_id']} flags {r['flags']}", policy=r.get("policy"),
                    drops=drops, would_drop=r.get("would_drop", {}), tx_bytes=r["tx_bytes"], tx_wire=r.get("tx_wire_bytes", 0), rx_wire=r.get("rx_wire_bytes", 0),
                    spent_tx=b.get("spent_tx", 0) if new else r["tx_bytes"], limit_tx=b.get("limit_tx", 0),
                    tripped=bool(b.get("tripped")) if new else r["drops_quota"] > 0, chain=r["ingress_chain"])
    return dict(vm_ip=ip, ifindex=0, enforced=False, state="no row", drops={}, new=False, vid=0, epoch=0, spent_tx=0, tripped=False, tx_bytes=0, tx_wire=0, chain=[])


def arm(machine, ip, net, names, port="", tx="0", rx="0", rate="0", action="egress_none"):
    names = names.split(",")
    ports = [dict(port=int(p.split("/")[0]), proto=p.split("/")[1]) for p in port.split(",") if p]
    limits = any(int(x) for x in (tx, rx, rate))
    budget = dict(tx_bytes=int(tx), rx_bytes=int(rx), action=action, rate_bytes_per_sec=int(rate), burst_bytes=0) if limits else None
    try:
        with open("/etc/virtax-sentry/policies.toml", "rb") as f: named = ",".join(names) in tomllib.load(f).get("policy", {})
    except FileNotFoundError: named = False
    # only a policy of the file can name the range that the rigs' servers stand in
    said = ask(op="arm", machine=machine, net=net, policy=dict(named=",".join(names)) if named else dict(allow=names), ports=ports, budget=budget)
    if said["status"] == "armed": return dict(protocol="new", **said, row=row(ip))
    if "unknown variant" not in said.get("error", "") and "not implemented" not in said.get("error", ""): return said
    said = [ask(op="apply_policy", policy_id=1, allowed_fqdns=names, vm_ips=[ip], enforce_fqdn=True, enforce_sni=True, dns_redirect=True, drop_ext_dns=True, sni_fail_closed=True)]
    if limits:     # the old daemon takes 0 burst as none at all
        said.append(ask(op="set_quota", vm_ip=ip, machine_id=machine, max_tx_bytes=int(tx), max_rx_bytes=int(rx), rate_bytes_per_sec=int(rate), burst_bytes=int(rate), action=action))
    bad = [s for s in said if s["status"] != "ok"]
    return bad[0] if bad else dict(status="armed", protocol="old", said=said, row=row(ip))


def dump(name):
    for d in (NEW, OLD):
        if os.path.exists(f"{d}/{name}"):
            r = subprocess.run(["bpftool", "-j", "map", "dump", "pinned", f"{d}/{name}"], stdout=subprocess.PIPE, text=True, check=True)     # an error is JSON, too
            return [(bytes(int(x, 16) for x in e["key"]), bytes(int(x, 16) for x in e["value"])) for e in json.loads(r.stdout) if "value" in e]
    raise SystemExit(f"no map {name}")


def grants(ip):
    """Entries of the machine at this address: the old map is keyed by address, the new one by vid."""
    r = row(ip)
    want, name = (r["vid"], "SENTRY_GRANTS") if r["new"] else (struct.unpack("!I", socket.inet_aton(ip))[0], "SENTRY_FQDN_ALLOW")
    return [socket.inet_ntoa(struct.pack("!I", struct.unpack_from("=I", k, 4)[0])) for k, _ in dump(name) if struct.unpack_from("=I", k)[0] == want]


def nobody():
    r = subprocess.run(["bpftool", "-j", "map", "lookup", "pinned", f"{NEW}/SENTRY_COUNTERS", "key", "0", "0", "0", "0"], capture_output=True, text=True)
    cpus = json.loads(r.stdout or "{}").get("values", []) if r.returncode == 0 else []
    each = lambda i: sum(int.from_bytes(bytes(int(x, 16) for x in c["value"][48 + 8 * i:56 + 8 * i]), "little") for c in cpus)     # Counters::drops
    return {n: each(i) for i, n in ((11, "NON_IPV4_BLOCKED"), (12, "UNKNOWN_TAP"), (13, "UNSTAMPED"), (28, "UNRESOLVED"), (41, "SPOOFED")) if each(i)}


def main():
    what, args = sys.argv[1], sys.argv[2:]
    if what == "arm":
        given = dict(a.split("=", 1) for a in args[4:]); out = arm(*args[:4], **given)
    elif what == "grant":
        out = ask(op="grant_fqdn", vm_ip=args[0], machine_id=args[1], fqdn=args[4] if len(args) > 4 else "example.com", ips=[args[2]], ttl_secs=int(args[3]))
        if out.get("refused") or out["status"] == "error": print(json.dumps(out)); sys.exit(1)
        if out.get("ttl_secs", MOST) < int(args[3]): print(f"RIG: sentryd grants {out.get('ttl_secs')} s, not {args[3]}", file=sys.stderr)
    elif what == "row": out = row(args[0])
    elif what == "drops": out = row(args[0])["drops"]
    elif what == "grants": out = grants(args[0])
    elif what == "reset":
        out = ask(op="reset_budget", machine=args[0], net=None)
        if "unknown variant" in out.get("error", ""): out = ask(op="reset_vm_epoch", vm_ip=args[1], machine_id=args[0], restore_seq=1)
    elif what == "nobody": out = nobody()
    elif what == "node": a = rows(); out = dict(mode=a.get("mode"), gate=a.get("gate"), machines=len(a["vms"]))
    else: out = ask(**json.loads(args[0]))
    print(json.dumps(out)); sys.exit(out.get("status") == "error" if isinstance(out, dict) else 0)


if __name__ == "__main__": main()
