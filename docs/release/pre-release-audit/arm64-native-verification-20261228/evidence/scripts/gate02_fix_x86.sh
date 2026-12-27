#!/usr/bin/env bash
# GATE-02 fix verification on .223 (Ubuntu 26.04 x86_64, systemd 259), clean Bash v3.3.7 host.
set -u
export LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8
GO=/opt/audit-223/bin/idleleo-linux-amd64
REC=/opt/audit-223/bin/idleleo-recover-linux-amd64
OUT=/opt/audit-223/gate02-fix
mkdir -p "$OUT"
FAILS=0
VER="0.3.0-rc.3+arm64-fix.20261228"
LOG="$OUT/0-pre-state.txt"

record() { echo "$*" | tee -a "$LOG"; }
assert_eq() {
  if [ "$2" = "$3" ]; then record "CHECK $1 OK ($2)"; else record "CHECK $1 FAIL got=$2 want=$3"; FAILS=$((FAILS+1)); fi
}
shellver() { python3 -c 'import json;d=json.load(open("/etc/idleleo/conf/install_config.json"));print(str(d.get("shell_version"))+" port="+str(d.get("port")))'; }
cfghash() { sha256sum /etc/idleleo/conf/xray/config.json 2>/dev/null | awk '{print $1}'; }
cfgnode() { stat -c '%U:%G %a' /etc/idleleo/conf/xray/config.json 2>/dev/null; }
entry() { readlink -f /usr/bin/idleleo; }
svc() { echo "xray=$(systemctl is-active xray) nginx=$(systemctl is-active nginx)"; }
unituser() { systemctl show -p User --value xray; }

python3 - "$GO" "$OUT/candidate-manifest.json" "$VER" <<'PY'
import hashlib, json, sys
p, out, ver = sys.argv[1], sys.argv[2], sys.argv[3]
sha = hashlib.sha256(open(p, "rb").read()).hexdigest()
json.dump({"version": ver, "sha256": sha, "goarch": "amd64"}, open(out, "w"), indent=2, sort_keys=True)
print("candidate_sha256=" + sha)
PY

LOG="$OUT/0-pre-state.txt"
record "captured_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
record "host=$(uname -a)"
record "kernel=$(uname -r) virt=$(systemd-detect-virt) systemd=$(systemctl --version | head -1)"
record "entry=$(entry)"
record "shell_version=$(shellver)"
record "config_sha256=$(cfghash)"
record "config_owner_mode=$(cfgnode)"
record "xray_unit_user=$(unituser)"
record "group_xray=$(getent group xray >/dev/null && echo present || echo absent)"
record "language_conf=$(ls /etc/idleleo/language.conf 2>/dev/null || echo absent)"
record "services=$(svc)"
record "go_bin_sha256=$(sha256sum $GO | awk '{print $1}')"
record "recover_bin_sha256=$(sha256sum $REC | awk '{print $1}')"
PRE_OWNER=$(stat -c '%U:%G' /etc/idleleo/conf/xray/config.json)
PRE_MODE=$(stat -c '%a' /etc/idleleo/conf/xray/config.json)
PRE_SHA=$(cfghash)
record "PRE owner=$PRE_OWNER mode=$PRE_MODE sha=$PRE_SHA"
assert_eq "pre xray" "$(systemctl is-active xray)" "active"

LOG="$OUT/F1-zh-prepare.txt"
record "== F1: default zh prepare without language.conf"
record "version_default=$($GO --version 2>&1)"
timeout 90 $GO bridge prepare --candidate "$GO" --candidate-manifest "$OUT/candidate-manifest.json" --recovery "$REC" --acknowledge-custom --json > "$OUT/1a-prepare.json" 2> "$OUT/1a-prepare.err"
PRC=$?
if [ "$PRC" -eq 0 ]; then record "STEP F1-zh-prepare rc=0"; else record "STEP F1-zh-prepare rc=$PRC FAIL"; FAILS=$((FAILS+1)); fi
if [ -s "$OUT/1a-prepare.err" ]; then record "prepare_stderr=$(head -c 300 "$OUT/1a-prepare.err" | tr '\n' ' ')"; fi
record "prepare=$(python3 -c 'import json;d=json.load(open("'"$OUT"'/1a-prepare.json"));print({k:d.get(k) for k in ["state","verdict","candidateVersion","candidatePinned"]})')"

LOG="$OUT/1-takeover1-state.txt"
record "== step1 takeover1"
timeout 90 $GO bridge audit --json > "$OUT/1a-audit.json" 2> "$OUT/1a-audit.err"; RC=$?
assert_eq "1a-audit rc" "$RC" "0"
timeout 90 $GO bridge validate --xray /usr/local/bin/xray --nginx /usr/sbin/nginx --json > "$OUT/1c-validate.json" 2> "$OUT/1c-validate.err"; RC=$?
assert_eq "1c-validate rc" "$RC" "0"
timeout 90 $GO bridge activate --json > "$OUT/1d-activate.json" 2> "$OUT/1d-activate.err"; RC=$?
assert_eq "1d-activate rc" "$RC" "0"
record "entry=$(entry)"
record "shell_version=$(shellver)"
record "config_sha256=$(cfghash)"
record "config_owner_mode=$(cfgnode)"
record "services=$(svc)"
assert_eq "takeover1 entry" "$(entry)" "/opt/idleleo/bin/idleleo"
assert_eq "takeover1 xray" "$(systemctl is-active xray)" "active"
assert_eq "takeover1 config" "$(cfgnode) $(cfghash)" "$PRE_OWNER $PRE_MODE $PRE_SHA"

LOG="$OUT/4-restore-state.txt"
record "== step2-4 backup create/verify/restore"
rm -f "$OUT/gate02-backup.tar.gz"
timeout 120 /usr/bin/idleleo backup create --out "$OUT/gate02-backup.tar.gz" --json > "$OUT/2-backup-create.json" 2> "$OUT/2-backup-create.err"; RC=$?
assert_eq "2-backup-create rc" "$RC" "0"
timeout 120 /usr/bin/idleleo backup verify --archive "$OUT/gate02-backup.tar.gz" --json > "$OUT/3-backup-verify.json" 2> "$OUT/3-backup-verify.err"; RC=$?
assert_eq "3-backup-verify rc" "$RC" "0"
T0=$(date +%s%3N)
timeout 120 /usr/bin/idleleo backup restore --archive "$OUT/gate02-backup.tar.gz" --yes --no-pre-backup --json > "$OUT/4-backup-restore.json" 2> "$OUT/4-backup-restore.err"; RC=$?
T1=$(date +%s%3N); record "restore_elapsed_ms=$((T1-T0))"
assert_eq "4-backup-restore rc" "$RC" "0"
record "entry=$(entry)"
record "shell_version=$(shellver)"
record "config_sha256=$(cfghash)"
record "config_owner_mode=$(cfgnode)"
record "xray_unit_user=$(unituser)"
record "services=$(svc)"
record "journal_tail:"
journalctl -u xray -n 6 --no-pager 2>&1 | sed 's/^/  /' | tee -a "$LOG"
assert_eq "restore xray" "$(systemctl is-active xray)" "active"
assert_eq "restore config" "$(cfgnode) $(cfghash)" "$PRE_OWNER $PRE_MODE $PRE_SHA"

LOG="$OUT/5-rollback-state.txt"
record "== step5 simulate ownership damage, then deactivate"
chown root:root /etc/idleleo/conf/xray/config.json
chmod 600 /etc/idleleo/conf/xray/config.json
record "simulated_damage config=$(cfgnode)"
timeout 60 /usr/bin/idleleo metadata export --out "$OUT/5-export.json" --json > "$OUT/5a-metadata-export.json" 2> "$OUT/5a-metadata-export.err"; RC=$?
assert_eq "5a-metadata-export rc" "$RC" "0"
timeout 90 /usr/bin/idleleo bridge deactivate --export "$OUT/5-export.json" --json > "$OUT/5-deactivate.json" 2> "$OUT/5-deactivate.err"; RC=$?
assert_eq "5-deactivate rc" "$RC" "0"
record "deactivate_actions=$(python3 -c 'import json;print(json.load(open("'"$OUT"'/5-deactivate.json")).get("actions"))')"
systemctl restart xray
sleep 1
record "entry=$(entry)"
record "shell_version=$(shellver)"
record "config_sha256=$(cfghash)"
record "config_owner_mode=$(cfgnode)"
record "services=$(svc)"
record "journal_tail:"
journalctl -u xray -n 4 --no-pager 2>&1 | sed 's/^/  /' | tee -a "$LOG"
assert_eq "deactivate entry" "$(entry)" "/etc/idleleo/install.sh"
assert_eq "deactivate config" "$(cfgnode) $(cfghash)" "$PRE_OWNER $PRE_MODE $PRE_SHA"
assert_eq "deactivate+restart xray" "$(systemctl is-active xray)" "active"

LOG="$OUT/6-takeover2-state.txt"
record "== step6 takeover2"
timeout 90 $GO bridge audit --json > "$OUT/6a-audit.json" 2> "$OUT/6a-audit.err"; RC=$?
assert_eq "6a-audit rc" "$RC" "0"
timeout 90 $GO bridge prepare --candidate "$GO" --candidate-manifest "$OUT/candidate-manifest.json" --recovery "$REC" --acknowledge-custom --json > "$OUT/6b-prepare.json" 2> "$OUT/6b-prepare.err"; RC=$?
assert_eq "6b-prepare rc" "$RC" "0"
timeout 90 $GO bridge validate --xray /usr/local/bin/xray --nginx /usr/sbin/nginx --json > "$OUT/6c-validate.json" 2> "$OUT/6c-validate.err"; RC=$?
assert_eq "6c-validate rc" "$RC" "0"
timeout 90 $GO bridge activate --json > "$OUT/6d-activate.json" 2> "$OUT/6d-activate.err"; RC=$?
assert_eq "6d-activate rc" "$RC" "0"
record "entry=$(entry)"
record "shell_version=$(shellver)"
record "config_sha256=$(cfghash)"
record "config_owner_mode=$(cfgnode)"
record "services=$(svc)"
assert_eq "takeover2 entry" "$(entry)" "/opt/idleleo/bin/idleleo"
assert_eq "takeover2 xray" "$(systemctl is-active xray)" "active"
assert_eq "takeover2 config" "$(cfgnode) $(cfghash)" "$PRE_OWNER $PRE_MODE $PRE_SHA"

echo "FAILS=$FAILS" | tee "$OUT/SUMMARY.txt"
if [ "$FAILS" -eq 0 ]; then echo "GATE02_FIX_ALL_PASS" | tee -a "$OUT/SUMMARY.txt"; else echo "GATE02_FIX_HAS_FAILURES" | tee -a "$OUT/SUMMARY.txt"; fi