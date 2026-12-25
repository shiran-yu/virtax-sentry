cd ~/tapwire; sudo rm -rf again; sha256sum sentry-tapwire sentry-ebpf
O=whole,split,split-reversed,small-writes,records,records-segments,resend,options,prefix,extensions,retry,app-data,overlap,one-before,lost-decoy,ip-length,urgent,syn-data,fragments,aimed-checksum,no-grant,not-tls,random-honest,random-hostile
sudo ./sentry-tapwire --object sentry-ebpf --setup v1.json --out again --jobs 4 --only $O 2>&1 | grep -E "^(object|kernel|seed|family|all)|rror"
sort again/cases.jsonl | md5sum
