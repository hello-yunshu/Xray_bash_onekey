set -euo pipefail
bin=${1:?candidate path}
w=$(mktemp -d ~/codex-home-rtl-labels-XXXXXX)
echo "$w"
c=rtl-final
tmp=$(docker exec "$c" mktemp -d /tmp/idleleo-rtl-XXXXXX)
trap 'docker exec "$c" rm -rf -- "$tmp"' EXIT
docker cp "$bin" "$c:$tmp/idleleo"
docker exec -i "$c" bash -s -- "$tmp" <<'INNER'
set -euo pipefail
w=$1
export DISPLAY=:109
test ! -e /tmp/.X109-lock
Xvfb "$DISPLAY" -screen 0 1100x760x24 >"$w/xvfb.log" 2>&1 &
xvfb=$!
term=
cleanup() {
  if [[ -n "$term" ]]; then kill "$term" 2>/dev/null || true; fi
  kill "$xvfb" 2>/dev/null || true
}
trap cleanup EXIT
for i in $(seq 1 15); do xwininfo -root >/dev/null 2>&1 && break; sleep .2; done
sha256sum "$w/idleleo" | awk '{print $1 "  idleleo"}' >"$w/candidate.txt"
for spec in fa-90x30 fa-40x24 en-90x30; do
  lang=${spec%-*}
  size=${spec#*-}
  printf '#!/bin/sh\nexec "%s/idleleo" --lang %s\n' "$w" "$lang" >"$w/run.sh"
  chmod +x "$w/run.sh"
  mlterm -g "$size" -e "$w/run.sh" >"$w/mlterm-$spec.log" 2>&1 &
  term=$!
  for i in $(seq 1 30); do xwininfo -root -children | grep -qi mlterm && break; sleep .2; done
  sleep 2
  window=$(xwininfo -root -children | awk '/mlterm/ && !found++ {print $1}')
  test -n "$window"
  import -window "$window" "$w/home-$spec.png"
  kill "$term" 2>/dev/null || true
  wait "$term" 2>/dev/null || true
  term=
done
dpkg-query -W -f='${Package} ${Version}\n' xvfb mlterm fonts-noto-core >"$w/tools.txt"
INNER
for f in candidate.txt tools.txt home-fa-90x30.png home-fa-40x24.png home-en-90x30.png; do docker cp "$c:$tmp/$f" "$w/$f"; done
