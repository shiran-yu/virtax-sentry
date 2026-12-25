#!/usr/bin/env bash
# Makes src/table.rs again, without root or docker: the builder that upstream pins (guest/linux/builder/Dockerfile),
# the kernel's source, upstream's configuration of it, then one compile of offsets.c. No kernel is built.
# usage: build.sh UPSTREAM_CHECKOUT bzImage WORK_DIR > table.rs
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); linux=$(cd "$1/guest/linux" && pwd); image=$(readlink -f "$2"); mkdir -p "$3"; cd "$3"
exec 3>&1 >&2
version=$(sed -n 's/^version=//p' "$linux/build"); sum=$(sed -n 's/^sha256=//p' "$linux/build")
digest=$(sed -n 's/^FROM ubuntu@//p' "$linux/builder/Dockerfile"); snapshot=$(sed -n 's/^ARG snapshot=//p' "$linux/builder/Dockerfile")
[ "$(sha256sum < "$image" | cut -d' ' -f1)" = "$(awk '$1=="x86-64"{print $2}' "$linux/sums")" ] || { echo "$image is not the kernel upstream pins"; exit 1; }

inside() { # a command in the builder's files, as root of a user namespace of its own
  unshare -rmpf --kill-child /bin/bash -c 'mount --rbind /dev rootfs/dev; mount -t proc proc rootfs/proc; mount -t tmpfs tmpfs rootfs/tmp
    exec chroot rootfs /usr/bin/env -i HOME=/tmp PATH=/usr/sbin:/usr/bin:/sbin:/bin KBUILD_BUILD_USER=virtax KBUILD_BUILD_HOST=virtax "$@"' _ "$@"; }

if [ ! -e rootfs/.made ]; then
  rm -rf rootfs; mkdir -p rootfs
  token=$(curl -fsS "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/ubuntu:pull" | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
  blob() { curl -fsSL -H "Authorization: Bearer $token" -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json' \
    -o "$2" "https://registry-1.docker.io/v2/library/ubuntu/$1/$3"; echo "${3#sha256:}  $2" | sha256sum -c --quiet; }
  blob manifests index "$digest"
  blob manifests manifest "$(python3 -I -c 'import json;print(next(m["digest"] for m in json.load(open("index"))["manifests"] if m["platform"]["architecture"]=="amd64"))')"
  for layer in $(python3 -I -c 'import json;print(*[l["digest"] for l in json.load(open("manifest"))["layers"]])'); do
    blob blobs layer "$layer"; tar -xzf layer -C rootfs --exclude='dev/*'; done
  mkdir -p rootfs/etc/ssl/certs; cp -L /etc/ssl/certs/ca-certificates.crt rootfs/etc/ssl/certs/; cp -L /etc/resolv.conf rootfs/etc/
  rm -f rootfs/etc/apt/sources.list.d/ubuntu.sources
  printf "deb https://snapshot.ubuntu.com/ubuntu/$snapshot %s main universe\n" noble noble-updates noble-security > rootfs/etc/apt/sources.list
  printf 'Package: *\nPin: origin snapshot.ubuntu.com\nPin-Priority: 1001\n' > rootfs/etc/apt/preferences.d/snapshot
  echo 'APT::Sandbox::User "root";' > rootfs/etc/apt/apt.conf.d/99root
  inside sh -c 'apt-get update -qq && apt-get dist-upgrade -y -qq --allow-downgrades --download-only &&
    apt-get install -y -qq --no-install-recommends --download-only gcc binutils make bc bison flex perl python3 libc6-dev libssl-dev libelf-dev'
  # Unpacked, not installed: one user is all this namespace has, and dpkg wants to give files to others.
  for deb in rootfs/var/cache/apt/archives/*.deb; do dpkg-deb --fsys-tarfile "$deb" | tar -x --no-same-owner --keep-directory-symlink -C rootfs; done
  inside sh -c 'ldconfig; ln -sf mawk /usr/bin/awk'
  touch rootfs/.made
fi
tree=rootfs/w/linux-$version
if [ ! -d "$tree" ]; then
  curl -fsSL -o linux.tar.xz "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$version.tar.xz"; echo "$sum  linux.tar.xz" | sha256sum -c --quiet
  mkdir -p rootfs/w; tar -xJf linux.tar.xz -C rootfs/w
fi
cp "$linux/configs/$version/x86-64.delta" rootfs/w/delta
inside sh -ec "cd /w/linux-$version; make -s x86_64_defconfig; scripts/kconfig/merge_config.sh -m -Q .config /w/delta >/dev/null; make -s olddefconfig; make -s mod2noconfig; make -s -j2 modules_prepare"
cmp "$tree/.config" "$linux/configs/$version/x86-64.config"; echo "the configuration is the one upstream keeps"
rm -rf rootfs/w/o; mkdir rootfs/w/o; cp "$here/offsets.c" rootfs/w/o/; echo 'obj-m := offsets.o' > rootfs/w/o/Kbuild
inside make -s -C "/w/linux-$version" M=/w/o KCFLAGS="-I/w/linux-$version" offsets.s
python3 "$here/table.py" "$image" rootfs/w/o/offsets.s >&3
