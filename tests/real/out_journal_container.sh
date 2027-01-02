#!/usr/bin/env bash
# out_journal_container.sh fedora|debian [main|servers]: run out_journal.py in a
# container that has systemd as process 1 and a real sshd. Images are pinned by digest.
set -euo pipefail
case "$1" in
  fedora) image=fedora@sha256:f01112b9a1f1d0504ad962d9adfa401425033f8ab067e0a821904ebdde5b8ca5
    install='dnf install -y -q systemd openssh-server openssh-clients sudo sshpass iproute python3 util-linux shadow-utils passwd' ;;
  debian) image=debian@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
    install='apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends systemd systemd-sysv openssh-server openssh-client sudo sshpass iproute2 python3 bsdutils util-linux passwd' ;;
esac
mode=${2:-main}
if [ "$mode" = servers ]; then
  case "$1" in
    fedora) install+=' postfix dovecot mariadb-server postgresql-server openvpn vsftpd openssl' ;;
    debian) install+=' postfix dovecot-imapd mariadb-server postgresql openvpn proftpd-core openssl' ;;
  esac
fi
printf 'FROM %s\nRUN %s\n' "$image" "$install" | docker build -q -t journal-test - >/dev/null
docker run -d --name journal --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  --tmpfs /run --tmpfs /run/lock -v "$PWD:/work:ro" journal-test /sbin/init >/dev/null
for _ in $(seq 60); do
  state=$(docker exec journal systemctl is-system-running 2>/dev/null || true)
  case "$state" in running|degraded) break ;; esac
  sleep 1
done
echo "container: $(docker exec journal sh -c '. /etc/os-release; echo "$PRETTY_NAME"'), systemd $state, process 1 is $(docker exec journal cat /proc/1/comm)"
docker exec -e ONESEC_BIN=/work/1sec -e JOURNAL_SYSTEM="$1" -e PYTHONDONTWRITEBYTECODE=1 journal python3 /work/tests/real/out_journal.py "$mode"
