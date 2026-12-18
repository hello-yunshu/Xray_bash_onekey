#!/usr/bin/env bash
# Round150 capability probe: records exact sandbox facts that gate the live-node work.
# Read-only except for package-manager cache refresh and a dry-run install simulation.
set -u
echo "probe-at=$(date -Iseconds)"
echo "kernel=$(uname -srm)"
echo "os=$(sed -n 's/^PRETTY_NAME="\(.*\)"/\1/p' /etc/os-release)"
echo "uid=$(id -u) euid=$(id -u) shell_uid=$(id -u)"
echo "sudo_nopasswd=$(sudo -n id -u 2>/dev/null || echo NO)"
echo "shell_caps_eff=$(awk '/CapEff/{print $2}' /proc/self/status)"
echo "shell_caps_bnd=$(awk '/CapBnd/{print $2}' /proc/self/status)"
echo "root_caps_eff=$(sudo -n awk '/CapEff/{print $2}' /proc/self/status 2>/dev/null || echo UNKNOWN)"
echo "root_caps_bnd=$(sudo -n awk '/CapBnd/{print $2}' /proc/self/status 2>/dev/null || echo UNKNOWN)"
echo "userns_unshare_uid=$(unshare -r id -u 2>&1)"
echo "max_user_namespaces=$(cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo absent)"
echo "systemd_runtime_dir=$(ls -d /run/systemd/system 2>/dev/null || echo absent)"
echo "systemctl_is_system_running=$(systemctl is-system-running 2>&1 | head -1)"
echo "systemd_run_user=$(systemd-run --user --scope true 2>&1 | head -1)"
for tool in docker podman nerdctl buildah crun runc conmon newuidmap newgidmap slirp4netns pasta debootstrap proot chroot qemu-system-x86_64 xray nginx; do
  if command -v "$tool" >/dev/null 2>&1; then
    echo "tool.$tool=$(command -v "$tool")"
  else
    echo "tool.$tool=MISSING"
  fi
done
echo "apt_package_count=$(apt-cache search . 2>/dev/null | wc -l)"
for pkg in podman docker.io uidmap crun debootstrap systemd-container; do
  candidate=$(apt-cache policy "$pkg" 2>/dev/null | awk '/Candidate:/{print $2}')
  echo "apt_candidate.$pkg=${candidate:-NONE}"
done
echo "apt_install_sim_podman=$(apt-get install -s podman 2>&1 | tail -2 | tr '\n' ' ')"
echo "network_debian=$(timeout 8 curl -s -o /dev/null -w '%{http_code}' https://deb.debian.org/ 2>&1 || echo FAILED)"
echo "subuid_entries=$(grep -c . /etc/subuid 2>/dev/null || echo 0)"
echo "subgid_entries=$(grep -c . /etc/subgid 2>/dev/null || echo 0)"
echo "pid1=$(ps -p 1 -o comm= 2>/dev/null || echo unknown)"
echo "cgroup=$(stat -fc %T /sys/fs/cgroup 2>/dev/null || echo absent)"
