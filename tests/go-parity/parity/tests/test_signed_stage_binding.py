"""Signed-stage evidence-binding regressions (audit item H-03).

The smoke must not trust a self-reported rc: it records and verifies the
product commit, the binary sha256 and the UTC timestamp, and fails closed on
a mismatch or missing binding fields.
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check_signed_stage.py"
LEDGER_SRC = ROOT / "cases" / "feature_contracts.json"
EXPECTED_COMMIT = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"


def fake_binary(tmp):
    bin_path = Path(tmp) / "idleleo"
    bin_path.write_text("#!/bin/sh\necho idleleo 0.3.0-test\n")
    bin_path.chmod(0o755)
    return bin_path, hashlib.sha256(bin_path.read_bytes()).hexdigest()


def write_evidence(tmp, fid, run_payload, result_payload=None):
    ev = Path(tmp) / fid
    ev.mkdir(parents=True, exist_ok=True)
    (ev / "run.json").write_text(json.dumps(run_payload), encoding="utf-8")
    if result_payload is not None:
        (ev / "fixture-result.json").write_text(json.dumps(result_payload), encoding="utf-8")
    return str(ev / "run.json"), str(ev / "fixture-result.json") if result_payload is not None else None


def invoke(*args):
    env = dict(os.environ)
    return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)],
                          text=True, capture_output=True, timeout=60, env=env)


class SignedStageBindingTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.bin, self.bin_sha = fake_binary(self.tmp)

    def tearDown(self):
        self._tmp.cleanup()

    def _ledger(self, payload_by_fid, result_by_fid=None):
        ledger = json.loads(LEDGER_SRC.read_text(encoding="utf-8"))
        evidence = {}
        for feature in ledger["features"]:
            fid = feature["id"]
            payload = payload_by_fid.get(fid)
            if payload is None:
                payload = {"fixture": fid, "rc": 0, "productCommit": EXPECTED_COMMIT,
                           "goBinSha256": self.bin_sha,
                           "generatedAt": "2026-12-23T00:00:00+00:00"}
            run_p, res_p = write_evidence(self.tmp, fid, payload,
                                           (result_by_fid or {}).get(fid))
            evidence[fid] = [run_p, res_p] if res_p else [run_p]
        for feature in ledger["features"]:
            feature["evidence"] = [p for p in evidence[feature["id"]] if p]
        ledger_path = Path(self.tmp) / "feature_contracts.json"
        ledger_path.write_text(json.dumps(ledger), encoding="utf-8")
        return ledger_path

    def test_bound_evidence_passes(self):
        run = {"fixture": "F01", "rc": 0, "productCommit": EXPECTED_COMMIT,
               "goBinSha256": self.bin_sha, "generatedAt": "2026-12-23T00:00:00+00:00"}
        result = dict(run)
        ledger = self._ledger({"F01": run}, {"F01": result})
        res = invoke("--go-bin", self.bin, "--ledger", ledger,
                     "--expected-commit", EXPECTED_COMMIT,
                     "--expected-bin-sha256", self.bin_sha)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_commit_mismatch_is_rejected(self):
        run = {"fixture": "F01", "rc": 0, "productCommit": "cafebeef",
               "goBinSha256": self.bin_sha, "generatedAt": "2026-12-23T00:00:00+00:00"}
        ledger = self._ledger({"F01": run})
        res = invoke("--go-bin", self.bin, "--ledger", ledger,
                     "--expected-commit", EXPECTED_COMMIT)
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertIn("evidence commit", res.stderr)

    def test_binary_sha_mismatch_is_rejected(self):
        run = {"fixture": "F01", "rc": 0, "productCommit": EXPECTED_COMMIT,
               "goBinSha256": "0" * 64, "generatedAt": "2026-12-23T00:00:00+00:00"}
        ledger = self._ledger({"F01": run})
        res = invoke("--go-bin", self.bin, "--ledger", ledger,
                     "--require-binding-match")
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertIn("evidence binary", res.stderr)

    def test_missing_binding_fields_rejected(self):
        run = {"fixture": "F01", "rc": 0}
        ledger = self._ledger({"F01": run})
        res = invoke("--go-bin", self.bin, "--ledger", ledger,
                     "--require-binding-match")
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertIn("missing binding fields", res.stderr)

    def test_run_json_fixture_mismatch_rejected(self):
        run = {"fixture": "F02", "rc": 0, "productCommit": EXPECTED_COMMIT,
               "goBinSha256": self.bin_sha, "generatedAt": "2026-12-23T00:00:00+00:00"}
        ledger = self._ledger({"F01": run})
        res = invoke("--go-bin", self.bin, "--ledger", ledger)
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertIn("run.json names fixture", res.stderr)


if __name__ == "__main__":
    unittest.main()
