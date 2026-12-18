#!/usr/bin/env bash
# Rill Xray Agent operational-intelligence regression (spec 19.1/19.2).
# Run under `set -euo pipefail` by the required "Test Install" job. Never
# `|| true`, never `continue-on-error`. Proves:
#   - the canonical native payload + systemd permission contract are wired
#   - the root observer writes the observation/topology views; the Runtime only
#     reads them and can never write that tree
#   - timeline / diagnose / feedback / inspect lifecycle on the native runtime
#   - diagnosis idempotency + restart persistence
#   - Route Assist / bounded auto stay OFF, canApply=false
set -euo pipefail

# --- static wiring checks (no root / no systemd needed) --------------------
# Runtime systemd unit grants read-only access to the xray observation tree;
# the Runtime user must never have a writable path into that tree.
grep -Fq 'ReadOnlyPaths=/var/lib/rill-xray-agent-root /var/lib/rill-xray-agent-xray' \
  systemd/rill-xray-agent-runtime.service
# Root observer systemd DAC contract: User=root Group=rill-xray-agent UMask=0027
# so produced files are 0640 root:rill-xray-agent (readable, not writable).
grep -Fq 'User=root' systemd/rill-xray-agent-xray-observe.service
grep -Fq 'Group=rill-xray-agent' systemd/rill-xray-agent-xray-observe.service
grep -Fq 'UMask=0027' systemd/rill-xray-agent-xray-observe.service
grep -Fq 'ExecStart=/opt/rill-xray-agent/bin/rill-xray-agent-observer' \
  systemd/rill-xray-agent-xray-observe.service
# Installer establishes the root:rill-xray-agent 2750 (setgid) DAC contract.
grep -Fq 'chmod 2750' scripts/rill_xray_agent_install.sh
grep -Fq 'chown root:rill-xray-agent' scripts/rill_xray_agent_install.sh
# CLI exposes diagnose / timeline / feedback / inspect.
grep -Fq -- '--rill-agent-diagnose' install.sh
grep -Fq -- '--rill-agent-timeline' install.sh
# Manager dispatches diagnose / timeline through the native runtime forwarder.
grep -Fq 'rxa_manage runtime-forward' scripts/rill_xray_agent_manager.sh
grep -Fq 'rxa_diagnose()' scripts/rill_xray_agent_manager.sh
# Safety invariants are never enabled by the integration. The canonical
# default config disables Route Assist and bounded auto; the native manage /
# root-policy side enforces the same floor for any user config.
grep -Fq '"routeAssistEnabled": false' rill_payload/config/default.json
grep -Fq '"boundedAutoAllowed": false' rill_payload/config/default.json
grep -Fq 'RILL_XRAY_AGENT_REQUIRED_CAPABILITIES' scripts/rill_xray_agent_manager.sh

# --- live lifecycle on the frozen native runtime ---------------------------
# The bundle is the shipped artifact, so the runtime under test is the exact
# binary the installer would place on a host.  Test-side Python only drives the
# IPC socket; nothing from the payload is imported.
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
tar -xzf assets/rill-xray-agent-xray-bundle.tar.gz -C "${WORK}" \
  assets/zig/x86_64-linux-musl/bin/rill-xray-agent-runtime
RUNTIME="${WORK}/assets/zig/x86_64-linux-musl/bin/rill-xray-agent-runtime"

RILL_RUNTIME="${RUNTIME}" RILL_SCRATCH="${WORK}/run" python3 - <<'PY'
import json, os, socket, subprocess, sys, tempfile, time
from pathlib import Path

RUNTIME = os.environ["RILL_RUNTIME"]
BASE = Path(os.environ["RILL_SCRATCH"])
BASE.mkdir(parents=True, exist_ok=True)
SOCK = BASE / "runtime.sock"
OBS = BASE / "status" / "xray-observation.json"
OBS.parent.mkdir(parents=True, exist_ok=True)
OBS.write_text(json.dumps({
    "schemaVersion": 1,
    "capturedAtEpochSeconds": int(time.time()),
    "xrayConfig": {"present": True, "safe": True, "sha256": "a" * 64},
    "nginxConfig": {"present": False},
    "installConfig": {"present": True, "safe": True, "sha256": "c" * 64},
    "xrayValidation": {"ok": True, "returnCode": 0},
    "nginxValidation": {"ok": False, "returnCode": 66},
    "services": {"xray": {"ok": True, "returnCode": 0},
                  "nginx": {"ok": False, "returnCode": 4}},
}))
TOPOLOGY = BASE / "status" / "route-topology.json"
TOPOLOGY.write_text(json.dumps({
    "schemaVersion": 2, "capturedAtEpochSeconds": int(time.time()),
    "configurationGeneration": 1, "wholeConfigSha256": "ab" * 32,
    "wholeConfigSafeDigest": "ab" * 32, "routingRulesCount": 0,
    "rules": [], "inbounds": [], "outbounds": [],
}))


def start():
    args = [
        RUNTIME, "--state-root", str(BASE / "state"),
        "--txn-root", str(BASE / "txn"), "--socket", str(SOCK),
        "--allowed-uid", str(os.getuid()), "--max-concurrency", "8",
        "--observation-path", str(OBS), "--timeline-dir", str(BASE / "history"),
        "--topology-path", str(TOPOLOGY), "--rillml-root", str(BASE / "rillml"),
        "--root-policy-projection", str(BASE / "policy.json"),
        "--auto-policy-path", str(BASE / "auto.json"),
        "--route-history-path", str(BASE / "history.jsonl"),
        "--apply-spool-dir", str(BASE / "spool"),
    ]
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    for _ in range(500):
        if SOCK.exists():
            return proc
        time.sleep(0.02)
    raise SystemExit("native runtime did not create its socket")


SEQ = {"n": 0}


def call(method, body):
    SEQ["n"] += 1
    envelope = {"schemaVersion": 3, "requestId": f"oi-{SEQ['n']}",
                "method": method, "body": body}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(30)
        sock.connect(str(SOCK))
        sock.sendall(json.dumps(envelope, sort_keys=True,
                                separators=(",", ":")).encode() + b"\n")
        buf = b""
        while b"\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
    return json.loads(buf.split(b"\n", 1)[0])


proc = start()
try:
    # timeline works (available flag may be False before any event exists)
    tl = call("timeline", {})
    assert "result" in tl and "available" in tl["result"], tl
    # diagnose -> healthy, advisory-only, decision registered
    d = call("diagnose", {})
    assert d["ok"], d
    assert d["result"]["canApply"] is False, d["result"]
    assert d["result"]["engineGeneration"] == 2, d["result"]
    assert d["result"]["status"] == "healthy", d["result"]["status"]
    decision = d["result"]["diagnosisId"]
    # same-evidence idempotency -> same diagnosisId, no conflict
    d2 = call("diagnose", {})
    assert d2["result"]["diagnosisId"] == decision, (d2["result"], decision)
    # inspect -> pending registered decision
    ins = call("inspect", {"decisionId": decision})
    assert ins["result"]["pending"] is not None, ins
    # fake feedback rejected
    fb = call("feedback", {"decisionId": "deadbeef" * 8, "outcome": "resolved",
                           "helpful": True, "diagnosisCorrect": True})
    assert not fb["ok"] and fb["error"]["code"] == "unknownDecision", fb
    # real feedback accepted, structured fields preserved
    fb = call("feedback", {"decisionId": decision, "outcome": "resolved",
                           "helpful": True, "diagnosisCorrect": True})
    assert fb["ok"] and fb["result"]["result"]["accepted"] is True, fb
    ins = call("inspect", {"decisionId": decision})
    assert ins["result"]["completed"]["payloadMeta"]["outcome"] == "resolved", ins
finally:
    proc.terminate()
    try:
        proc.wait(timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()

# restart -> feedback persisted in the lease/journal state
SOCK.unlink(missing_ok=True)
proc = start()
try:
    ins = call("inspect", {"decisionId": decision})
    assert ins["result"]["completed"]["payloadMeta"]["outcome"] == "resolved", ins
    before = (OBS.read_bytes(), TOPOLOGY.read_bytes())
    call("diagnose", {})
    call("timeline", {})
    after = (OBS.read_bytes(), TOPOLOGY.read_bytes())
    assert before == after, "the runtime must never write the observation tree"
finally:
    proc.terminate()
    try:
        proc.wait(timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()

print("Operational Intelligence live native lifecycle passed")
PY

echo 'Rill Xray Agent operational-intelligence regression passed'
