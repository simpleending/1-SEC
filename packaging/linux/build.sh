#!/bin/sh
# Makes the deb and the rpm package from a finished Linux program. It downloads
# nothing and installs nothing. dpkg-deb makes the deb, rpmbuild the rpm.
#
#   build.sh PROGRAM VERSION amd64|arm64 FOLDER [deb|rpm]
set -eu

stop() { echo "build.sh: $*" >&2; exit 1; }
[ $# -ge 4 ] || stop "use: build.sh PROGRAM VERSION amd64|arm64 FOLDER [deb|rpm]"
program=$1 version=${2#v} arch=$3 out=$4 kind=${5:-both}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)

case "$version" in
  *[!0-9A-Za-z.-]* | [!0-9]* | "") stop "$version is not a version" ;;
esac
# 0.8.0-rc.1 comes before 0.8.0, which both formats write with a tilde. The
# names of the files keep the dash, because GitHub changes a tilde in a name.
name=$version
version=$(printf %s "$version" | tr - '~')
case "$arch" in
  amd64) rpm_arch=x86_64 machine=3e00 ;;
  arm64) rpm_arch=aarch64 machine=b700 ;;
  *) stop "$arch is not amd64 or arm64" ;;
esac
case "$kind" in both | deb | rpm) ;; *) stop "$kind is not deb or rpm" ;; esac
[ "$(od -An -tx1 -N4 "$program" | tr -d ' \n')" = 7f454c46 ] || stop "$program is not a Linux program"
[ "$(od -An -tx1 -j18 -N2 "$program" | tr -d ' \n')" = "$machine" ] || stop "$program is not for $arch"

mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
umask 022

# The same files for both formats.
files=$work/files
mkdir -p "$files/usr/bin" "$files/usr/lib/systemd/system" "$files/etc/1sec" \
  "$files/usr/share/man/man1" "$files/usr/share/doc/1sec"
cp "$program" "$files/usr/bin/1sec"
tr -d '\r' <"$repo/packaging/systemd/1sec.service" |
  sed 's|^ExecStart=/usr/local/bin/1sec |ExecStart=/usr/bin/1sec |' >"$files/usr/lib/systemd/system/1sec.service"
grep -q '^ExecStart=/usr/bin/1sec up ' "$files/usr/lib/systemd/system/1sec.service" || stop "the unit file has another ExecStart"
tr -d '\r' <"$repo/packaging/service/config.yaml" >"$files/etc/1sec/config.yaml"
grep -q '^  dry_run: true$' "$files/etc/1sec/config.yaml" || stop "the first settings must not block"
tr -d '\r' <"$here/1sec.1" | gzip -9n >"$files/usr/share/man/man1/1sec.1.gz"
tr -d '\r' <"$repo/LICENSE" >"$files/usr/share/doc/1sec/copyright"
tr -d '\r' <"$repo/docs/service.md" >"$files/usr/share/doc/1sec/service.md"
tr -d '\r' <"$repo/configs/default.yaml" >"$files/usr/share/doc/1sec/all-settings.yaml"
find "$files" -type f -exec chmod 0644 {} +
chmod 0755 "$files/usr/bin/1sec"
chmod 0600 "$files/etc/1sec/config.yaml"

if [ "$kind" != rpm ]; then
  deb=$work/deb
  cp -a "$files" "$deb"
  mkdir "$deb/DEBIAN"
  cat >"$deb/DEBIAN/control" <<CONTROL
Package: 1sec
Version: $version
Architecture: $arch
Maintainer: 1-SEC project <support@driftrail.com>
Installed-Size: $(du -sk "$files" | cut -f1)
Depends: passwd
Recommends: systemd
Section: admin
Priority: optional
Homepage: https://1-sec.dev
Description: watches this computer for attacks and warns
 One program with 16 protection modules. This package brings a system
 service. It does not start by itself, and its first settings only warn.
 Start it with: sudo 1sec service start
CONTROL
  echo /etc/1sec/config.yaml >"$deb/DEBIAN/conffiles"
  for script in postinst prerm postrm; do
    tr -d '\r' <"$here/deb/$script" >"$deb/DEBIAN/$script"
    chmod 0755 "$deb/DEBIAN/$script"
  done
  dpkg-deb --root-owner-group -Zxz --build "$deb" "$out/1sec_${name}_$arch.deb"
fi

if [ "$kind" != deb ]; then
  tr -d '\r' <"$here/1sec.spec" >"$work/1sec.spec"
  rpmbuild -bb --quiet --target "$rpm_arch-linux" \
    --define "_topdir $work/rpm" --define "_rpmdir $out" \
    --define "_rpmfilename 1sec-$name.$rpm_arch.rpm" \
    --define "package_version $version" --define "staged $files" "$work/1sec.spec"
fi
ls -l "$out"
