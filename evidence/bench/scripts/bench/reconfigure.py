"""On the node: reconfigure.py SERVICE N. Changes a host service in the worker's configuration, so that the worker replaces it when it starts again:
one more allowed name, or for sentry-gw, which has no names there, another way to write the path of its socket."""
import re, sys, tomllib
path, (service, n) = "/etc/virtax/worker.toml", sys.argv[1:]
old = open(path).read(); named = re.search(rf'''^name = ["']{service}["']''', old, re.M).start()
place, more = (r"(?<=/run/virtax-sentry/)", "./") if service == "sentry-gw" else (r'''(?=["']load\.example\.com["'])''', f'"n{n}.example.com", ')
at = named + re.search(place, old[named:]).start(); new = old[:at] + more + old[at:]
changed = [a["name"] for a, b in zip(*(sorted(tomllib.loads(t)["common"]["host_services"], key=lambda s: s["name"]) for t in (old, new))) if a != b]
assert changed == [service], changed
open(path, "w").write(new)
