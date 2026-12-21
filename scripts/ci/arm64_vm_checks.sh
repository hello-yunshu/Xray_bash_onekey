#!/usr/bin/env bash
# Full-system arm64 verification with qemu-system-aarch64 and the official
# pinned Debian 12 genericcloud arm64 image. TCG emulation (no KVM on hosted
# runners), so this is explicitly emulated arm64, not physical hardware.
set -euo pipefail

idleleo_arm64=${1:?usage: arm64_vm_checks.sh <idleleo-arm64> <xray-arm64> [outdir]}
xray_arm64=${2:?usage: arm64_vm_checks.sh <idleleo-arm64> <xray-arm64> [outdir]}
outdir=${3:-$PWD}

IMAGE_VERSION="20261217-2695"
IMAGE_NAME="debian-12-genericcloud-arm64-${IMAGE_VERSION}.qcow2"
IMAGE_URL="https://cloud.debian.org/images/cloud/bookworm/${IMAGE_VERSION}/${IMAGE_NAME}"
SUMS_URL="https://cloud.debian.org/images/cloud/bookworm/${IMAGE_VERSION}/SHA512SUMS"

assert() { local d=$1; shift; if "$@"; then echo "PASS $d"; else echo "FAIL $d: $*" >&2; exit 1; fi; }

WORK=$(mktemp -d)
export WORK outdir
QEMU_PID=""
cleanup() {
    set +e
    if [ -n "$QEMU_PID" ]; then kill "$QEMU_PID" >/dev/null 2>&1; wait "$QEMU_PID" 2>/dev/null; fi
    [ -f "$WORK/console.log" ] && cp "$WORK/console.log" "$outdir/arm64-vm-console.log"
}
trap cleanup EXIT

echo "Downloading pinned Debian cloud image ${IMAGE_VERSION}..."
curl -fsSL --retry 3 --max-time 600 -o "$WORK/$IMAGE_NAME" "$IMAGE_URL"
curl -fsSL --retry 3 -o "$WORK/SHA512SUMS" "$SUMS_URL"
(cd "$WORK" && grep " $IMAGE_NAME\$" SHA512SUMS > expected.sha512 && sha512sum -c expected.sha512)
echo "PASS cloud image sha512 verified"

qemu-img create -f qcow2 -b "$WORK/$IMAGE_NAME" -F qcow2 "$WORK/disk.qcow2" 4G >/dev/null
ssh-keygen -t ed25519 -N '' -f "$WORK/id_ed25519" >/dev/null
PUBKEY=$(cat "$WORK/id_ed25519.pub")
cat > "$WORK/user-data" <<EOF
#cloud-config
users:
  - default
  - name: audit
    gecos: audit
    shell: /bin/bash
    lock_passwd: true
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - $PUBKEY
ssh_pwauth: false
disable_root: true
runcmd:
  - [ systemctl, enable, --now, ssh ]
EOF
printf 'instance-id: audit-arm64-vm\nlocal-hostname: audit-arm64\n' > "$WORK/meta-data"
cloud-localds "$WORK/seed.img" "$WORK/user-data" "$WORK/meta-data"

BIOS=""
for candidate in /usr/share/qemu-efi-aarch64/QEMU_EFI.fd /usr/share/AAVMF/AAVMF_CODE.fd; do
    if [ -f "$candidate" ]; then BIOS="$candidate"; break; fi
done
[ -n "$BIOS" ] || { echo "UEFI firmware for aarch64 not found" >&2; exit 2; }
echo "Using UEFI firmware: $BIOS"

# Origin HTTP server on the runner, reachable from the guest via 10.0.2.2.
mkdir -p "$WORK/origin"
printf 'arm64-origin-ok\n' > "$WORK/origin/marker"
python3 -m http.server 18080 --bind 0.0.0.0 --directory "$WORK/origin" > "$WORK/origin-http.log" 2>&1 &
HTTP_PID=$!
trap 'kill "$HTTP_PID" >/dev/null 2>&1 || true; cleanup' EXIT

echo "Booting qemu-system-aarch64 (TCG) ..."
qemu-system-aarch64 \
    -machine virt -cpu max -smp 2 -m 3072 \
    -accel tcg,thread=multi \
    -bios "$BIOS" \
    -drive if=virtio,format=qcow2,file="$WORK/disk.qcow2" \
    -drive if=virtio,format=raw,file="$WORK/seed.img" \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22 \
    -device virtio-net-pci,netdev=net0 \
    -display none -monitor none -serial file:"$WORK/console.log" &
QEMU_PID=$!

SSH_OPTS=(-i "$WORK/id_ed25519" -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o BatchMode=yes -o LogLevel=ERROR)
SSH_READY=0
for i in $(seq 1 90); do
    if ! kill -0 "$QEMU_PID" 2>/dev/null; then
        echo "FAIL qemu exited early" >&2
        tail -100 "$WORK/console.log" >&2 || true
        exit 1
    fi
    if ssh "${SSH_OPTS[@]}" audit@127.0.0.1 true >/dev/null 2>&1; then
        SSH_READY=1
        break
    fi
    if [ $((i % 6)) = 0 ]; then
        echo "waiting for arm64 VM ssh (${i}0s)..."
        tail -5 "$WORK/console.log" 2>/dev/null || true
    fi
    sleep 10
done
if [ "$SSH_READY" != "1" ]; then
    echo "FAIL arm64 VM did not reach SSH within 900s (TCG emulation)" >&2
    tail -120 "$WORK/console.log" >&2 || true
    exit 1
fi
echo "PASS arm64 VM booted and accepted SSH"

run_vm() { ssh "${SSH_OPTS[@]}" audit@127.0.0.1 "$@"; }
ARCH=$(run_vm uname -m)
assert "guest architecture aarch64" bash -c '[ "'"$ARCH"'" = aarch64 ]'
scp -q -i "$WORK/id_ed25519" -P 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    "$idleleo_arm64" "$xray_arm64" audit@127.0.0.1:/tmp/
run_vm 'chmod 0755 /tmp/'"$(basename "$idleleo_arm64")"' /tmp/'"$(basename "$xray_arm64")"
IDLE_REMOTE="/tmp/$(basename "$idleleo_arm64")"
XRAY_REMOTE="/tmp/$(basename "$xray_arm64")"

# Install Xray on the arm64 guest as a real systemd service and prove a real
# client session through it (doctor --client-probe uses the guest's xray).
set +e
run_vm "sudo $IDLE_REMOTE --root / --json --lang en xray install --mode reality \
    --domain example.com --port 8443 --listen 127.0.0.1 \
    --binary $XRAY_REMOTE" > "$outdir/arm64-vm-install.json" 2> "$outdir/arm64-vm-install.err"
INSTALL_RC=$?
set -e
cat "$outdir/arm64-vm-install.json" | head -c 800; echo
[ "$INSTALL_RC" = "0" ] || { echo "FAIL arm64 xray install rc=$INSTALL_RC: $(tail -c 500 "$outdir/arm64-vm-install.err")" >&2; exit 1; }
python3 - "$outdir/arm64-vm-install.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("validatorExit") == 0, d
assert d.get("serviceActive") == "active", d
PY
assert "arm64 xray.service active" test "$(run_vm systemctl is-active xray.service)" = active
run_vm "ss -ltn | grep -q :8443"
echo "PASS arm64 port 8443 listening"
XVER=$(run_vm "/usr/local/bin/xray version" | sed -n "1p")
echo "guest xray: $XVER"
assert "arm64 guest xray version" grep -qi Xray <<<"$XVER"

set +e
run_vm "sudo $IDLE_REMOTE --root / --json --lang en doctor --client-probe \
    --probe-url http://10.0.2.2:18080/marker --probe-expect arm64-origin-ok" \
    > "$outdir/arm64-vm-doctor.json" 2> "$outdir/arm64-vm-doctor.err"
DOCTOR_RC=$?
set -e
cat "$outdir/arm64-vm-doctor.json" | head -c 1200; echo
if [ "$DOCTOR_RC" != "0" ]; then
    echo "FAIL arm64 real-client probe rc=$DOCTOR_RC: $(tail -c 600 "$outdir/arm64-vm-doctor.err")" >&2
    exit 1
fi
python3 - "$outdir/arm64-vm-doctor.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("healthy") is True, d
c = [x for x in d["checks"] if x["id"] == "client-probe"][0]
assert c["status"] == "ok" and c["evidence"] == "REAL_CLIENT_PASS", c
PY
echo "PASS real arm64 Xray client session reached origin through the VM"
echo "ALL_ARM64_VM_CHECKS_PASSED"
