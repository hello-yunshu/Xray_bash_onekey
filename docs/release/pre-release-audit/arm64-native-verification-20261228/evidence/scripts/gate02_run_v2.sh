#!/usr/bin/env bash
# GATE-02 on native arm64 (v2): real Bash v3.3.7 -> Go takeover -> backup/restore -> rollback -> takeover2
# v2 changes: record ownership/unit user, reproduce zh default-locale prepare friction first,
# export metadata before bridge deactivate, record post-restore/post-rollback service health,
# and log operator remediation (restore Bash baseline file owner) before takeover2.
set -u
export LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8
GO=/opt/audit-b/bin/idleleo-linux-arm64
REC=/opt/audit-b/bin/idleleo-recover-linux-arm64
OUT=/opt/audit-b/gate02
mkdir -p "$OUT"
CAPTURED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
FAILS=0

python3 - "$GO" "$OUT/candidate-manifest.json" <<'PY'
import json, hashlib, sys
p, out = sys.argv[1], sys.argv[2]
sha = hashlib.sha256(open(p, "rb").read()).hexdigest()
json.dump({"version": "0.3.0-rc.3+arm64-audit.20261228", "sha256": sha, "goarch": "arm64"},
          open(out, "w"), indent=2, sort_keys=True)
print("candidate_sha256=" + sha)
PY

shellver() { python3 -c 'import json;d=json.load(open("/etc/idleleo/conf/install_config.json"));print(str(d.get("shell_version"))+" port="+str(d.get("port")))'; }
cfghash() { sha256sum /etc/idleleo/conf/xray/config.json 2>/dev/null | awk '{print $1}'; }
cfgnode() { stat -c '%U:%G %a' /etc/idleleo/conf/xray/config.json 2>/dev/null; }
entry() { readlink -f /usr/bin/idleleo; }
svc() { echo "xray=$(systemctl is-active xray) nginx=$(systemctl is-active nginx)"; }
unituser() { systemctl show -p User --value xray; }
mark() { # name rc
  if [ "$2" -eq 0 ]; then echo "STEP $1 rc=0"; else echo "STEP $1 rc=$2 FAIL"; FAILS=$((FAILS+1)); fi
}

{
echo "captured_at=$CAPTURED_AT"
echo "host=$(uname -a)"
echo "kernel=$(uname -r) virt=$(systemd-detect-virt) systemd=$(systemctl --version | head -1)"
echo "== step0 pre-state (bash 3.3.7 installed)"
echo "entry=$(entry)"
echo "shell_version=$(shellver)"
echo "config_sha256=$(cfghash)"
echo "config_owner_mode=$(cfgnode)"
echo "xray_unit_user=$(unituser)"
echo "group_xray=$(getent group xray >/dev/null && echo present || echo absent)"
echo "language_conf=$(ls /etc/idleleo/language.conf 2>/dev/null || echo absent)"
echo "services=$(svc)"
echo "go_bin_sha256=$(sha256sum $GO | awk '{print $1}')"
echo "recover_bin_sha256=$(sha256sum $REC | awk '{print $1}')"
echo "installer_sha256=$(sha256sum $OUT/../install.sh.bashv337 2>/dev/null | awk '{print $1}')"
} | tee "$OUT/0-pre-state.txt"

PRE_OWNER_GROUP=$(stat -c '%U:%G' /etc/idleleo/conf/xray/config.json)
PRE_MODE=$(stat -c '%a' /etc/idleleo/conf/xray/config.json)
echo "PRE config owner_group=$PRE_OWNER_GROUP mode=$PRE_MODE" | tee "$OUT/0-pre-owner.txt"

echo "== F1: zh default-locale prepare check (stock Bash host has no language.conf)"
{
echo "version_default=$(/opt/audit-b/bin/idleleo-linux-arm64 --version 2>&1)"
} | tee "$OUT/F1-default-version.txt"
timeout 90 $GO bridge prepare --candidate "$GO" --candidate-manifest "$OUT/candidate-manifest.json" --recovery "$REC" --acknowledge-custom --json > "$OUT/F1-zh-prepare.json" 2> "$OUT/F1-zh-prepare.err"; ZHRC=$?
echo "F1_zh_prepare_rc=$ZHRC err=$(head -c 300 "$OUT/F1-zh-prepare.err" | tr '\n' ' ')" | tee "$OUT/F1-zh-prepare-result.txt"
echo "== set host language to en for candidate self-version parse"
timeout 60 $GO --root / --lang en --json language set en --container > "$OUT/0b-language-set.json" 2> "$OUT/0b-language-set.err"; LRC=$?
echo "language_set_rc=$LRC langconf=$(head -c 300 /etc/idleleo/language.conf 2>/dev/null | tr '\n' ' ')" | tee "$OUT/0b-language-set-result.txt"
echo "version_en=$(timeout 15 $GO --version 2>&1)" | tee -a "$OUT/0b-language-set-result.txt"
[ "$LRC" -eq 0 ] || FAILS=$((FAILS+1))

echo "== step1 takeover1 (prepare/validate/activate)"
timeout 90 $GO bridge audit --json > "$OUT/1a-audit.json" 2> "$OUT/1a-audit.err"; mark "1a-audit" $?
timeout 90 $GO bridge prepare --candidate "$GO" --candidate-manifest "$OUT/candidate-manifest.json" --recovery "$REC" --acknowledge-custom --json > "$OUT/1b-prepare.json" 2> "$OUT/1b-prepare.err"; mark "1b-prepare" $?
timeout 90 $GO bridge validate --xray /usr/local/bin/xray --nginx /usr/sbin/nginx --json > "$OUT/1c-validate.json" 2> "$OUT/1c-validate.err"; mark "1c-validate" $?
timeout 90 $GO bridge activate --json > "$OUT/1d-activate.json" 2> "$OUT/1d-activate.err"; mark "1d-activate" $?
ENT=$(entry)
{
echo "entry=$ENT"
if [ "$ENT" = "/opt/idleleo/bin/idleleo" ]; then timeout 15 /usr/bin/idleleo --lang en --version; else echo "entry unexpectedly $ENT"; fi
echo "shell_version=$(shellver)"
echo "config_sha256=$(cfghash)"
echo "config_owner_mode=$(cfgnode)"
echo "services=$(svc)"
} | tee "$OUT/1-takeover1-state.txt"
[ "$ENT" = "/opt/idleleo/bin/idleleo" ] || FAILS=$((FAILS+1))

echo "== step2 backup create"
rm -f "$OUT/gate02-backup.tar.gz"
timeout 120 /usr/bin/idleleo backup create --out "$OUT/gate02-backup.tar.gz" --json > "$OUT/2-backup-create.json" 2> "$OUT/2-backup-create.err"; mark "2-backup-create" $?

echo "== step3 backup verify"
timeout 120 /usr/bin/idleleo backup verify --archive "$OUT/gate02-backup.tar.gz" --json > "$OUT/3-backup-verify.json" 2> "$OUT/3-backup-verify.err"; mark "3-backup-verify" $?

echo "== step4 backup restore"
T0=$(date +%s%3N)
timeout 120 /usr/bin/idleleo backup restore --archive "$OUT/gate02-backup.tar.gz" --yes --no-pre-backup --json > "$OUT/4-backup-restore.json" 2> "$OUT/4-backup-restore.err"; RRC=$?
T1=$(date +%s%3N); echo "restore_elapsed_ms=$((T1-T0))" > "$OUT/4-restore-elapsed.txt"
mark "4-backup-restore" $RRC
{
echo "entry=$(entry)"
echo "shell_version=$(shellver)"
echo "config_sha256=$(cfghash)"
echo "config_owner_mode=$(cfgnode)"
echo "xray_unit_user=$(unituser)"
echo "services=$(svc)"
echo "journal_tail:"; journalctl -u xray -n 6 --no-pager 2>&1 | sed 's/^/  /'
} | tee "$OUT/4-restore-state.txt"

echo "== step5 rollback to bash (metadata export then bridge deactivate)"
timeout 60 /usr/bin/idleleo metadata export --out "$OUT/5-export.json" --json > "$OUT/5a-metadata-export.json" 2> "$OUT/5a-metadata-export.err"; mark "5a-metadata-export" $?
timeout 90 /usr/bin/idleleo bridge deactivate --export "$OUT/5-export.json" --json > "$OUT/5-deactivate.json" 2> "$OUT/5-deactivate.err"; mark "5-deactivate" $?
{
echo "entry=$(entry)"
echo "shell_version=$(shellver)"
echo "config_sha256=$(cfghash)"
echo "config_owner_mode=$(cfgnode)"
echo "services=$(svc)"
echo "journal_tail:"; journalctl -u xray -n 4 --no-pager 2>&1 | sed 's/^/  /'
ls -l /usr/bin/idleleo
} | tee "$OUT/5-rollback-state.txt"

echo "== operator remediation before takeover2 (restore pre-takeover owner/mode of legacy config)"
{
if [ "$(systemctl is-active xray)" != "active" ]; then
  echo "before: services=$(svc) config=$(cfgnode)"
  chown "$PRE_OWNER_GROUP" /etc/idleleo/conf/xray/config.json
  chmod "$PRE_MODE" /etc/idleleo/conf/xray/config.json
  systemctl restart xray
  sleep 1
  echo "remediation=chown $PRE_OWNER_GROUP && chmod $PRE_MODE && systemctl restart xray"
  echo "after: services=$(svc) config=$(cfgnode)"
else
  echo "not needed: xray active after rollback"
fi
} | tee "$OUT/5b-operator-remediation.txt"

echo "== step6 takeover2"
timeout 90 $GO bridge audit --json > "$OUT/6a-audit.json" 2> "$OUT/6a-audit.err"; mark "6a-audit" $?
timeout 90 $GO bridge prepare --candidate "$GO" --candidate-manifest "$OUT/candidate-manifest.json" --recovery "$REC" --acknowledge-custom --json > "$OUT/6b-prepare.json" 2> "$OUT/6b-prepare.err"; mark "6b-prepare" $?
timeout 90 $GO bridge validate --xray /usr/local/bin/xray --nginx /usr/sbin/nginx --json > "$OUT/6c-validate.json" 2> "$OUT/6c-validate.err"; mark "6c-validate" $?
timeout 90 $GO bridge activate --json > "$OUT/6d-activate.json" 2> "$OUT/6d-activate.err"; mark "6d-activate" $?
ENT=$(entry)
{
echo "entry=$ENT"
if [ "$ENT" = "/opt/idleleo/bin/idleleo" ]; then timeout 15 /usr/bin/idleleo --lang en --version; else echo "entry unexpectedly $ENT"; fi
echo "shell_version=$(shellver)"
echo "config_sha256=$(cfghash)"
echo "config_owner_mode=$(cfgnode)"
echo "services=$(svc)"
} | tee "$OUT/6-takeover2-state.txt"
[ "$ENT" = "/opt/idleleo/bin/idleleo" ] || FAILS=$((FAILS+1))

echo "FAILS=$FAILS" | tee "$OUT/SUMMARY.txt"
if [ "$FAILS" -eq 0 ]; then echo "GATE02_ALL_COMMAND_STEPS_RC0" | tee -a "$OUT/SUMMARY.txt"; else echo "GATE02_HAS_COMMAND_FAILURES" | tee -a "$OUT/SUMMARY.txt"; fi
echo "NOTE: check 4-restore-state.txt / 5-rollback-state.txt service health separately (see F1/F2 findings)." | tee -a "$OUT/SUMMARY.txt"