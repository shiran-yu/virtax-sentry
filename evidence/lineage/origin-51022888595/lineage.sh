#!/usr/bin/env bash
# Which lasting trace names the machine a fork comes from. No sentryd: run with sentry=no.
set -uo pipefail
cd "$(dirname "$0")/.."; . ~/virtax-one/env; mkdir -p logs/lineage; L=$PWD/logs/lineage; PATH=$PATH:/usr/sbin
python3 -m venv /tmp/v && /tmp/v/bin/pip -q install grpcio protobuf 2>&1 | tail -1
vx version; systemctl is-active sentryd
sudo --preserve-env=VIRTAX_API,VIRTAX_API_KEY,HOME timeout 420 /tmp/v/bin/python ci/lineage.py "$L" 2>&1; echo "rc=$?"
echo "== the worker's journal: what it says of forks and merges"
sudo journalctl -u virtax-worker --no-pager -o short-precise | grep -E 'captured point=|carry_on.*Fetch|merged into one|machine restarted itself' | sed -E 's/runner[^ ]* //; s/2026[^ ]*Z +INFO //' | cut -c1-330 | tee "$L/worker-journal.txt" | tail -60
sudo cp /var/lib/virtax/worker/held.json "$L/held-at-the-end.json"; sudo chown -R "$USER" "$L"
exit 0
