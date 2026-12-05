#!/usr/bin/env bash
# Re-check the round-4 CLI localization on a real binary, one message per locale.
#
# Every case is a command line a person can actually type; nothing is mocked and
# no catalog value is printed from the source. The output of this script is the
# evidence: for each locale the three mapped messages appear translated while the
# suite-pinned tokens stay English and every exit code stays 2.
#
# Usage: cli_i18n_check.sh BINARY OUT_DIR
set -uo pipefail

B="${1:?binary path}"
OUT="${2:?output dir}"
mkdir -p "$OUT"
LOG="$OUT/cli-i18n-check.txt"
: >"$LOG"

# sample <label> <lang> <args...>
sample() {
  local label="$1" lang="$2"
  shift 2
  local err rc
  err=$("$B" --lang "$lang" "$@" 2>&1 >/dev/null)
  rc=$?
  printf 'case=%-22s lang=%-2s rc=%d stderr=%s\n' "$label" "$lang" "$rc" "$err" >>"$LOG"
}

for lang in zh en fr fa ru ko; do
  sample relay-target "$lang" xray install --role relay --target bad
  sample listen-port "$lang" xray install --role relay --target 1.2.3.4:443 --listen-port abc
  sample private-key-mutual "$lang" xray generate --private-key AAAA --private-key-file /etc/hostname
done

# The six texts the go-parity suite pins must stay byte-identical in every
# locale, including the one where the interface is otherwise translated.
for lang in zh en; do
  sample pinned-unknown-flag "$lang" xray logs show --bogus
  sample pinned-stats-root "$lang" stats query --path /etc/idleleo/conf/xray/config.json
done

{
  echo "# expected"
  echo "relay-target/listen-port/private-key-mutual: localized prose, rc=2"
  echo "pinned-unknown-flag: 'unknown flag: --bogus', rc=2"
  echo "pinned-stats-root: 'stats query requires root', rc=5 (root refusal, unchanged)"
} >>"$LOG"

cat "$LOG"
