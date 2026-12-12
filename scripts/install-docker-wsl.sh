#!/usr/bin/env bash
# Local, explicit WSL provisioning. Run as root; never formats a physical disk.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
store=/var/lib/vulnfixloop
# Docker/containerd layers live in a loop-mounted ext4 image. The image must be
# on an SSD volume: the original USB-HDD placement measured ~6 MB/s direct
# writes, which makes image pulls and `docker commit` take tens of minutes.
image="${VULNFIXLOOP_DOCKER_IMAGE:-/mnt/d/VulnFixLoopData/docker-data.ext4}"
test "$(id -u)" = 0
mkdir -p "$(dirname "$image")"
test -d /mnt/e/VulnFixLoop
if ! mountpoint -q "$store"; then
  mkdir -p "$store"
  if test ! -e "$image"; then
    (set -o noclobber; : > "$image")
    /mnt/c/Windows/System32/fsutil.exe sparse setflag "$(wslpath -w "$image")"
    truncate -s 256G "$image"
    mkfs.ext4 -q -m 0 -L vulnfixloop -E nodiscard,lazy_itable_init=1,lazy_journal_init=1 "$image"
  fi
  test "$(blkid -p -s TYPE -o value "$image")" = ext4
  mount -o loop,noatime "$image" "$store"
fi
if ! grep -qF "$image /var/lib/vulnfixloop " /etc/fstab; then
  printf '%s\n' "$image /var/lib/vulnfixloop ext4 loop,noatime,noauto,nofail 0 0" >> /etc/fstab
fi
mkdir -p /etc/docker /etc/containerd /etc/apt/keyrings
if { test -e /etc/docker/daemon.json && ! grep -q '"data-root": "/var/lib/vulnfixloop/docker"' /etc/docker/daemon.json; } ||
   { test -e /etc/containerd/config.toml && ! grep -q '^root = "/var/lib/vulnfixloop/containerd"' /etc/containerd/config.toml; }; then
  echo 'Existing Docker/containerd configuration found; inspect before changing.' >&2
  exit 1
fi
if test ! -e /etc/docker/daemon.json; then
cat > /etc/docker/daemon.json <<'EOF'
{
  "data-root": "/var/lib/vulnfixloop/docker",
  "max-concurrent-downloads": 12,
  "log-driver": "local",
  "log-opts": {"max-size": "10m", "max-file": "3"}
}
EOF
fi
if test ! -e /etc/containerd/config.toml; then
cat > /etc/containerd/config.toml <<'EOF'
version = 2
root = "/var/lib/vulnfixloop/containerd"
state = "/run/containerd"
EOF
fi
for svc in docker containerd; do
  mkdir -p "/etc/systemd/system/$svc.service.d"
  printf '%s\n' '[Unit]' 'RequiresMountsFor=/var/lib/vulnfixloop' > "/etc/systemd/system/$svc.service.d/vulnfixloop-storage.conf"
done
curl -fsSL --retry 3 --max-time 60 https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
. /etc/os-release
printf '%s\n' 'Types: deb' 'URIs: https://download.docker.com/linux/ubuntu' "Suites: $VERSION_CODENAME" 'Components: stable' "Architectures: $(dpkg --print-architecture)" 'Signed-By: /etc/apt/keyrings/docker.asc' > /etc/apt/sources.list.d/docker.sources
apt-get update
apt-get -o Dpkg::Options::=--force-confold install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl daemon-reload
systemctl enable --now containerd docker
docker version
docker info --format '{{json .}}' > /mnt/e/VulnFixLoop/logs/docker-info.json
findmnt "$store"
df -h "$store" /mnt/e
