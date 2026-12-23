#!/usr/bin/env python3
"""H_TESTS negative gate validation.

Runs mutations against disposable copies under /tmp. The source checkout is
never modified. Each case records: expectation, actual rc, stdout/stderr,
and whether the gate failed as designed.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

SRC = Path("/home/user/Doubao/chats/38461603898436866/Xray_bash_onekey")
PARITY_SRC = SRC / "tests/go-parity/parity"
NEG_ROOT = Path("/tmp/H_TESTS_neg")
OUT_DIR = Path(__file__).resolve().parent

CASES = []


def case(name, expect_rc, expect_in_stdout=None, expect_in_stderr=None):
    def deco(fn):
        CASES.append((name, expect_rc, expect_in_stdout, expect_in_stderr, fn))
        return fn
    return deco


def fresh_copy(name):
    # Preserve the repo depth: <case>/go-parity/parity/{scripts,cases,features}
    # so check_signed_stage's REPO = ROOT.parents[2] resolves to <case>.
    t = NEG_ROOT / name
    shutil.rmtree(t, ignore_errors=True)
    shutil.copytree(PARITY_SRC, t / "go-parity" / "parity",
                    ignore=shutil.ignore_patterns("evidence"))
    return t


def invoke(script, ledger=None, extra_env=None, args=None):
    env = dict(os.environ)
    env.pop("GITHUB_ACTIONS", None)
    env.pop("GITHUB_SHA", None)
    if extra_env:
        env.update(extra_env)
    cmd = [sys.executable, str(script)]
    if ledger:
        cmd += ["--ledger", str(ledger)]
    if args:
        cmd += args
    res = subprocess.run(cmd, text=True, capture_output=True, env=env, timeout=60)
    return res.returncode, res.stdout.strip(), res.stderr.strip()


@case("N1_ledger_pending_must_block", 2, expect_in_stdout="pending 1")
def n1(t):
    led = t / "go-parity/parity/cases/feature_contracts.json"
    data = json.loads(led.read_text())
    data["features"][0]["status"] = "PENDING_GO_IMPLEMENTATION"
    led.write_text(json.dumps(data))
    return invoke(t / "go-parity/parity/scripts/check_release_gate.py")


@case("N2_missing_fixture_must_block", 2, expect_in_stdout="missing executable feature tests 1")
def n2(t):
    (t / "go-parity/parity/features/F03_test.py").unlink()
    return invoke(t / "go-parity/parity/scripts/check_release_gate.py")


@case("N3_forged_pass_evidence_alone_cannot_pass", 3, expect_in_stderr="checked CI runner")
def n3(t):
    # Forged evidence JSON must never grant success. The release gate does not
    # parse ledger evidence payloads; outside a checked CI runner it returns 3
    # before any fixture runs.
    led = t / "go-parity/parity/cases/feature_contracts.json"
    data = json.loads(led.read_text())
    for f in data["features"]:
        f["status"] = "VERIFIED_GO_PARITY"
        f["evidence"] = ["evidence/fake.json"]
    led.write_text(json.dumps(data))
    ev = t / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    (ev / "fake.json").write_text(json.dumps({"verdict": "PASS", "go_commit": "fake"}))
    return invoke(t / "go-parity/parity/scripts/check_release_gate.py",
                  args=["--bash-repo", str(t), "--native-go-dir", str(t),
                        "--require-package", "github.com/hello-yunshu/Xray_bash_onekey/internal/service"])


@case("N4_preview_gate_digest_mismatch_must_refuse", 2, expect_in_stderr="check_release_gate.py changed")
def n4(t):
    # Pin a digest that does not match this gate file.
    bad = hashlib.sha256(b"not-the-gate").hexdigest()
    return invoke(t / "go-parity/parity/scripts/check_preview_gate.py",
                  extra_env={"RELEASE_GATE_SHA256": bad},
                  args=["--go-bin", sys.executable, "--bash-repo", str(SRC)])


@case("N5_preview_unsigned_ledger_must_refuse", 2, expect_in_stderr="non-final statuses")
def n5(t):
    led = t / "go-parity/parity/cases/feature_contracts.json"
    data = json.loads(led.read_text())
    data["features"][0]["status"] = "PENDING_GO_IMPLEMENTATION"
    led.write_text(json.dumps(data))
    gate_digest = hashlib.sha256((t / "go-parity/parity/scripts/check_release_gate.py").read_bytes()).hexdigest()
    return invoke(t / "go-parity/parity/scripts/check_preview_gate.py",
                  extra_env={"RELEASE_GATE_SHA256": gate_digest},
                  args=["--go-bin", sys.executable, "--bash-repo", str(SRC)])


@case("N6_signed_stage_runjson_fixture_mismatch_must_fail", 2, expect_in_stderr="names fixture 'F02'")
def n6(t):
    # ROOT=t/go-parity/parity; REPO=ROOT.parents[2]=NEG_ROOT. Evidence lives there.
    led = t / "go-parity/parity/cases/feature_contracts.json"
    data = json.loads(led.read_text())
    repo = NEG_ROOT
    for f in data["features"]:
        ev = repo / "evidence" / f["id"]
        ev.mkdir(parents=True, exist_ok=True)
        wrong = "F02" if f["id"] == "F01" else f["id"]
        (ev / "run.json").write_text(json.dumps({"fixture": wrong, "rc": 0}))
        f["evidence"] = [f"evidence/{f['id']}/run.json"]
    led.write_text(json.dumps(data))
    return invoke(t / "go-parity/parity/scripts/check_signed_stage.py", ledger=led,
                  args=["--go-bin", sys.executable])


@case("N7_hygiene_public_ip_must_flag", 1, expect_in_stdout="finding(s)")
def n7(t):
    leak = t / "go-parity/parity/cases/leak.txt"
    leak.write_text("contact 45.33.32.156 on this host")
    res = subprocess.run([sys.executable, str(t / "go-parity/parity/scripts/check_evidence_hygiene.py"), str(leak)],
                         text=True, capture_output=True, env=dict(os.environ), timeout=60)
    return res.returncode, res.stdout.strip(), res.stderr.strip()


def main():
    shutil.rmtree(NEG_ROOT, ignore_errors=True)
    summary = []
    for name, expect_rc, expect_out, expect_err, fn in CASES:
        t = fresh_copy(name)
        rc, out, err = fn(t)
        ok = rc == expect_rc
        if expect_out:
            ok = ok and expect_out in out
        if expect_err:
            ok = ok and expect_err in err
        rec = {"case": name, "expect_rc": expect_rc, "actual_rc": rc,
               "failed_as_designed": ok, "stdout": out[-2000:], "stderr": err[-2000:]}
        summary.append(rec)
        print(f"{name}: rc={rc} expect={expect_rc} designed-fail={ok}")
    (OUT_DIR / "neg-results.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    bad = [s["case"] for s in summary if not s["failed_as_designed"]]
    print("UNEXPECTED:", bad if bad else "none")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
