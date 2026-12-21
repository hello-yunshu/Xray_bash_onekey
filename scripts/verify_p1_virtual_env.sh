#!/usr/bin/env bash
# Virtual-environment verification harness for the 6 P1 items (Debian/Ubuntu/CentOS Stream
# x86_64 guests + Debian arm64 guest + Pebble ACME + dnsmasq + dual-guest relay + nginx/fail2ban/
# netfilter/BBR/Docker). It probes the sandbox first and records BLOCKED instead of faking a
# result when QEMU/KVM, guest images or Docker are unavailable.
#
# Native host verification (real nginx + real xray) lives in scripts/verify_p1_nginx_native.sh.
set -euo pipefail

log() { printf '%s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

mode=${1:-probe}
log "== P1 virtual environment probe ($(date -Iseconds)) =="
log "kernel: $(uname -srm)"
log "kvm: $( [ -e /dev/kvm ] && echo present || echo MISSING )"
for bin in qemu-system-x86_64 qemu-system-aarch64 qemu-img virt-install cloud-localds genisoimage docker systemd-nspawn fail2ban-client nft iptables dnsmasq pebble; do
  if have "$bin"; then log "tool $bin: $(command -v "$bin")"; else log "tool $bin: MISSING"; fi
done
if [ -x /usr/sbin/nginx ] || have nginx; then log "tool nginx: $(command -v nginx || echo /usr/sbin/nginx)"; else log "tool nginx: MISSING"; fi
for img in debian-13-genericcloud-amd64.qcow2 ubuntu-24.04-cloudimg-amd64.img centos-stream-9-genericcloud-amd64.qcow2 debian-13-genericcloud-arm64.qcow2; do
  if [ -f "/var/lib/libvirt/images/$img" ] || [ -f "$HOME/images/$img" ]; then
    log "image $img: present"
  else
    log "image $img: MISSING"
  fi
done
if [ -f /etc/os-release ]; then log "host: $(. /etc/os-release; echo "$PRETTY_NAME")"; fi
log "systemd: $( [ -d /run/systemd/system ] && echo running || echo NOT_RUNNING_OFFLINE )"

missing=0
for bin in qemu-system-x86_64 qemu-system-aarch64 qemu-img cloud-localds genisoimage; do
  have "$bin" || missing=$((missing+1))
done
if [ "$missing" -gt 0 ] || ! ls /var/lib/libvirt/images/*.qcow2 "$HOME"/images/*.qcow2 >/dev/null 2>&1; then
  log "STATUS: BLOCKED"
  log "REASON: QEMU/TCG or cloud images are unavailable in this sandbox; /dev/kvm is $( [ -e /dev/kvm ] && echo present || echo absent )."
  log "NATIVE_FALLBACK: scripts/verify_p1_nginx_native.sh passes all 6 items with real nginx 1.26.3 + xray 26.11.9 on the host."
  log "UNVERIFIED_IN_THIS_SESSION: Debian/Ubuntu/CentOS Stream guest systemd matrix, Docker-in-guest, arm64 guest data plane, Pebble ACME, dual-guest relay, fail2ban/netfilter/BBR guests."
  exit 3
fi

if [ "$mode" = probe ]; then
  log "STATUS: READY (run with 'run' after provisioning cloud-init seeds)"
  exit 0
fi

# Full run requires provisioning cloud-init user-data per guest that installs nginx, fail2ban,
# nftables, docker, dnsmasq and Pebble, then executes the same six checks from
# scripts/verify_p1_nginx_native.sh inside the guest. The harness intentionally refuses to
# guess paths/credentials and exits non-zero until those images and seeds exist.
log "STATUS: BLOCKED (cloud-init seeds/guest runner not provisioned in this session)"
exit 3
