#!/usr/bin/env bash
# Shows that the deb and the rpm hold byte for byte the program of the archive.
#
#   same-program.sh FOLDER      with the files of one release
set -euo pipefail
cd "$1"
for pair in amd64:x86_64 arm64:aarch64; do
  arch=${pair%:*}
  archives=(1sec_*_linux_"$arch".tar.gz) debs=(1sec_*_"$arch".deb) rpms=(1sec-*."${pair#*:}".rpm)
  [ ${#archives[@]}${#debs[@]}${#rpms[@]} = 111 ] || { echo "not one archive, deb and rpm for $arch" >&2; exit 1; }
  want=$(tar -xzOf "${archives[0]}" 1sec | sha256sum)
  deb=$(dpkg-deb --fsys-tarfile "${debs[0]}" | tar -xO ./usr/bin/1sec | sha256sum)
  rpm=$(rpm2cpio "${rpms[0]}" | cpio -i --quiet --to-stdout ./usr/bin/1sec | sha256sum)
  [ "$want" = "$deb" ] && [ "$want" = "$rpm" ] || { echo "another program in a package for $arch: $want $deb $rpm" >&2; exit 1; }
  [ "${want%% *}" != "$(printf '' | sha256sum | cut -d' ' -f1)" ] || { echo "an empty program for $arch" >&2; exit 1; }
  echo "$arch: the archive, ${debs[0]} and ${rpms[0]} hold the program ${want%% *}"
done
