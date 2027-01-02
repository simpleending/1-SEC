#!/usr/bin/env bash
# service_container.sh: run service.py in a Fedora container that has systemd as
# process 1. The image is pinned by digest. Run on a CI machine only.
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] || { echo "only on CI machines" >&2; exit 1; }
image=fedora@sha256:f01112b9a1f1d0504ad962d9adfa401425033f8ab067e0a821904ebdde5b8ca5
printf 'FROM %s\nRUN dnf install -y -q systemd python3 util-linux shadow-utils iproute iptables-nft procps-ng\n' "$image" |
  docker build -q -t service-test - >/dev/null
docker run -d --name service --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  --tmpfs /run --tmpfs /run/lock -v "$PWD:/work:ro" service-test /sbin/init >/dev/null
state=
for _ in $(seq 60); do
  state=$(docker exec service systemctl is-system-running 2>/dev/null || true)
  case "$state" in running | degraded) break ;; esac
  sleep 1
done
echo "container: $(docker exec service sh -c '. /etc/os-release; echo "$PRETTY_NAME"'), systemd $state, process 1 is $(docker exec service cat /proc/1/comm)"
inside() { docker exec -e GITHUB_ACTIONS=true -e PYTHONDONTWRITEBYTECODE=1 -w /root service python3 /work/tests/real/service.py "$@"; }
failed=0
inside /work/1sec service /work/1sec-new || failed=1
inside /work/old/1sec-0.7.90.x86_64.rpm packages "/work/$(ls dist/1sec-*.x86_64.rpm)" "/work/$(ls dist/1sec_*_linux_amd64.tar.gz)" || failed=1
exit "$failed"
