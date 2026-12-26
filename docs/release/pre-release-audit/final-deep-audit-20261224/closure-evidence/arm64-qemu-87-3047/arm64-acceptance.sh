#!/bin/bash
exec > >(tee -a /root/arm64-acceptance.log) 2>&1
B=/usr/local/bin/idleleo-arm64-3047
R=/usr/local/bin/idleleo-recover-arm64-3047
echo "=== ARM64 ACCEPTANCE START $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
echo "uname: $(uname -a)"
echo "arch: $(uname -m)"
grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release
echo "systemd: $(systemctl --version | head -1)"
echo "binary_sha256:"
sha256sum "$B" "$R"
echo "--- version"
timeout 180 "$B" --version; echo "version_rc=$?"
echo "--- help"
timeout 180 "$B" --help > /tmp/arm64-help.txt 2>&1; echo "help_rc=$?"; head -5 /tmp/arm64-help.txt
echo "--- status fresh root (expect rc=3 uninstalled)"
timeout 180 "$B" --root / status --json; echo "status_rc=$?"
echo "--- real-root backup create/verify/dry-run with existing managed share symlink"
rm -rf /etc/idleleo /usr/local/share/xray /tmp/arm64-backup.tar.gz /tmp/arm64-sandbox /tmp/arm64-sandbox.tar.gz
mkdir -p /etc/idleleo/conf /etc/idleleo/v1 /etc/idleleo/share/xray /usr/local/share
printf '{"engine":"go","version":"0.3.0-rc.3-measured-rework-20261225","shell_version":"0.3.0-rc.3-measured-rework-20261225"}\n' > /etc/idleleo/conf/install_config.json
printf '{"data":"original"}\n' > /etc/idleleo/v1/data.json
printf '{"share":"original"}\n' > /etc/idleleo/share/xray/config.json
ln -sfn /etc/idleleo/share/xray /usr/local/share/xray
timeout 180 "$B" backup create --out /tmp/arm64-backup.tar.gz --json; echo "create_rc=$?"
timeout 180 "$B" backup verify --archive /tmp/arm64-backup.tar.gz --json; echo "verify_rc=$?"
printf '{"data":"changed"}\n' > /etc/idleleo/v1/data.json
timeout 180 "$B" backup restore --archive /tmp/arm64-backup.tar.gz --dry-run --json; echo "dryrun_rc=$?"
echo "--- isolated sandbox with preexisting managed share symlink: backup create/verify/restore + stale prune"
mkdir -p /tmp/arm64-sandbox/etc/idleleo/conf /tmp/arm64-sandbox/etc/idleleo/v1 /tmp/arm64-sandbox/etc/idleleo/share/xray /tmp/arm64-sandbox/usr/local/share
printf 'I_ACCEPT_DISPOSABLE_SANDBOX\n' > /tmp/arm64-sandbox/.idleleo-phase01-sandbox
printf 'sandbox-original\n' > /tmp/arm64-sandbox/etc/idleleo/v1/data.txt
printf '{"share":"original"}\n' > /tmp/arm64-sandbox/etc/idleleo/share/xray/config.json
ln -sfn /etc/idleleo/share/xray /tmp/arm64-sandbox/usr/local/share/xray
timeout 180 "$B" --root /tmp/arm64-sandbox backup create --out /tmp/arm64-sandbox.tar.gz --json; echo "sandbox_create_rc=$?"
timeout 180 "$B" --root /tmp/arm64-sandbox backup verify --archive /tmp/arm64-sandbox.tar.gz --json > /tmp/arm64-sbverify.json 2>&1; echo "sandbox_verify_rc=$?"
printf 'sandbox-changed\n' > /tmp/arm64-sandbox/etc/idleleo/v1/data.txt
printf 'stale\n' > /tmp/arm64-sandbox/etc/idleleo/v1/stale.txt
timeout 180 "$B" --root /tmp/arm64-sandbox backup restore --archive /tmp/arm64-sandbox.tar.gz --yes --no-pre-backup --json; echo "sandbox_restore_rc=$?"
echo "sandbox_data=$(cat /tmp/arm64-sandbox/etc/idleleo/v1/data.txt)"
echo "sandbox_stale_pruned=$(test ! -e /tmp/arm64-sandbox/etc/idleleo/v1/stale.txt && echo yes || echo no)"
echo "sandbox_share_link=$(readlink /tmp/arm64-sandbox/usr/local/share/xray)"
echo "sandbox_share_link_ok=$(test -L /tmp/arm64-sandbox/usr/local/share/xray && echo yes || echo no)"
echo "--- idleleo-recover no-journal negative path (expect rc=2 diagnostic)"
timeout 180 "$R" -root /tmp/arm64-sandbox -json; echo "recover_rc=$?"
echo "=== ARM64 ACCEPTANCE END $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
