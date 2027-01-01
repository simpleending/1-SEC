# build.sh gives package_version and staged, the folder with everything in place.
# (A macro with the name files would replace the word of the section below.)
Name:     1sec
Version:  %{package_version}
Release:  1
Summary:  Watches this computer for attacks and warns
License:  AGPL-3.0-only
URL:      https://1-sec.dev
Requires: systemd
Requires(pre): shadow-utils
AutoReqProv: no

# The program stays byte for byte the one that was built and checked.
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none
%global _binary_payload w9.gzdio

%description
One program with 16 protection modules. This package brings a system service.
It does not start by itself, and its first settings only warn.
Start it with: sudo 1sec service start

%install
mkdir -p %{buildroot}
cp -a %{staged}/. %{buildroot}/

%files
%defattr(-,root,root,-)
/usr/bin/1sec
/usr/lib/systemd/system/1sec.service
%dir /etc/1sec
%config(noreplace) %verify(not user group) /etc/1sec/config.yaml
%doc /usr/share/man/man1/1sec.1.gz
%license /usr/share/doc/1sec/copyright
%dir /usr/share/doc/1sec
%doc /usr/share/doc/1sec/service.md
%doc /usr/share/doc/1sec/all-settings.yaml

%pre
getent group onesec >/dev/null || groupadd --system onesec
getent passwd onesec >/dev/null ||
  useradd --system --gid onesec --no-create-home --home-dir /var/lib/1sec --shell /usr/sbin/nologin onesec

%post
# The settings are closed, and the service has to read them.
if [ "$(stat -c %%U:%%a /etc/1sec/config.yaml)" = root:600 ]; then
  chown onesec:onesec /etc/1sec/config.yaml
fi
if [ -d /run/systemd/system ]; then systemctl daemon-reload || :; fi
if [ "$1" -eq 1 ]; then
  echo "1-SEC is installed but does not run yet. Start it with: sudo 1sec service start"
fi

%preun
# A unit in /etc/systemd/system was made by somebody else.
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ] && [ ! -e /etc/systemd/system/1sec.service ]; then
  systemctl disable --now 1sec.service || :
fi

%postun
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || :
  if [ "$1" -ge 1 ]; then systemctl try-restart 1sec.service || :; fi
fi
