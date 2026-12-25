#!/usr/bin/env bash
# The shipped guest kernel under QEMU, its memory in a file, and sentry-peek held against what the guest says.
# Exits 1 if any answer was wrong. usage: qemu.sh bzImage sentry-peek OUT_DIR [kvm|la57]     la57: 5-level page tables, emulated
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); image=$1 peek=$2 out=$3 how=${4:-kvm}
mkdir -p "$out"; rm -f "$out/serial.txt"; root=$(mktemp -d); memory=$(mktemp /dev/shm/peek.XXXXXX); pid= bad=0
trap 'rm -rf "$root" "$memory"; [ -z "$pid" ] || kill "$pid" 2>/dev/null || true' EXIT
py=$(readlink -f "$(command -v python3)"); lib=$(python3 -c 'import sysconfig;print(sysconfig.get_path("stdlib"))')
mkdir -p "$root"/{usr/bin,proc,sys,dev,tmp} "$root$lib"
cp "$py" "$root/usr/bin/python3"
(cd "$lib" && find . -name '*.py' -o -name '*.so' | grep -vE '/(test|idlelib|tkinter|ensurepip|lib2to3|pydoc_data|dist-packages)/' | cpio -pdm --quiet "$root$lib")
for f in "$py" "$lib"/lib-dynload/{_ctypes,_socket,_posixsubprocess,fcntl,_random,math,select,resource}*.so; do
  { [ ! -e "$f" ] || ldd "$f"; } | grep -oE '/[^ ]+' || true; done | sort -u | while read -r l; do mkdir -p "$root$(dirname "$l")"; cp -L --update=none "$l" "$root$l"; done
cp "$here/guest.py" "$root/"; install -m 755 "$here/init.py" "$root/init"; chmod 755 "$root"
(cd "$root" && find . | cpio -o -H newc --quiet -R 0:0 | gzip -1) > "$out/initramfs.gz"
case $how in kvm) cpu=(-accel kvm -cpu host);; la57) cpu=(-accel tcg,thread=multi -cpu max,la57=on);; esac
timeout 900 qemu-system-x86_64 -M q35,memory-backend=m "${cpu[@]}" -smp 2 -m 768M -object "memory-backend-file,id=m,size=768M,mem-path=$memory,share=on" \
  -kernel "$image" -initrd "$out/initramfs.gz" -append "console=ttyS0 quiet panic=-1 PYTHONDONTWRITEBYTECODE=1 QUIET=${QUIET:-60}" \
  -display none -no-reboot -serial "file:$out/serial.txt" -net none & pid=$!
wait_for() { for _ in $(seq "${2:-120}"); do grep -q "^$1" "$out/serial.txt" 2>/dev/null && return; kill -0 $pid || break; sleep 1; done; echo "the guest never said $1"; tail -5 "$out/serial.txt"; exit 1; }
wait_for listed 400
tr -d '\r' < "$out/serial.txt" > "$out/truth.txt"
# Held still for the copy, or its pages would be of different moments.
pkill -STOP -P "$pid"; cp --sparse=always "$memory" "$out/memory.raw"; pkill -CONT -P "$pid"
"$peek" tasks "file:$memory" > "$out/truth.txt.tasks"; head -2 "$out/truth.txt.tasks"
echo "== while the guest is quiet"; PEEK="$peek" "$here/check.py" "file:$memory" "$out/truth.txt" | tee "$out/quiet.txt" || bad=1
wait_for churning 400
tr -d '\r' < "$out/serial.txt" > "$out/again.txt"; mv "$out/truth.txt.tasks" "$out/again.txt.tasks"
echo "== while processes come and go"
PEEK="$peek" "$here/check.py" "file:$memory" "$out/again.txt" | tee "$out/churn.txt" || bad=1
wait_for crowded 400
echo "== 20 more processes and 20000 more sockets"
tr -d '\r' < "$out/serial.txt" | grep '^took ' > "$out/took.txt"
PEEK="$peek" "$here/check.py" "file:$memory" "$out/again.txt" --churn "$out/took.txt" | tee "$out/crowd.txt" || bad=1
exit "$bad"
