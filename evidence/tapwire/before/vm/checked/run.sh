# run.sh NAME ARGS...: one run of the rig in virtax-dev, in ~/tapwire, under a memory cap
cd ~/tapwire; N=$1; shift; sudo rm -rf checked-$N; sha256sum sentry-tapwire; uptime -s; date
sudo systemd-run -q --wait --pipe -p MemoryMax=1G -p MemorySwapMax=0 --working-directory=$PWD ./sentry-tapwire --out checked-$N "$@" 2>&1 | sed '/^xdp/,$d'
sudo chown -R virtax checked-$N; sort checked-$N/cases.jsonl | md5sum; gzip -9 checked-$N/*.jsonl; ls -l checked-$N; ip netns; date
