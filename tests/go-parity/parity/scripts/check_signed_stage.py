#!/usr/bin/env python3
"""Signed-stage smoke for the preview workflow.

The preview channel deliberately refuses a signed feature ledger. Once F01-F28
are signed, this script runs instead and proves the signed stage is coherent:
exactly 28 unique features, no pending entries, every referenced evidence file
exists, each run.json matches its fixture with rc=0, and the built binary
answers.

Evidence binding (audit item H-03):
  * run.json / fixture-result.json record the product commit, the binary
    sha256 and a UTC timestamp; the smoke no longer trusts the self-reported
    rc alone.
  * `--expected-commit` / `--expected-bin-sha256` pin the commit and binary
    the evidence must bind to. `--require-binding-match` additionally forces
    the recorded binary sha256 to match the built binary passed via --go-bin
    and rejects evidence missing the binding fields. A mismatch is fail-closed.

It never runs the preview fixtures, never claims a preview PASS and never
grants release authority.
"""
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parents[2]
EXPECTED = {f"F{i:02d}" for i in range(1, 29)}
SIGNED = {"VERIFIED_GO_PARITY", "APPROVED_SAFE_DIVERGENCE"}
BINDING_FIELDS = ("productCommit", "goBinSha256", "generatedAt")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _read_json(path):
    return json.loads(path.read_text())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--go-bin", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, default=ROOT / "cases" / "feature_contracts.json")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--expected-commit", default="",
                        help="productCommit the evidence must bind to (fail-closed on mismatch)")
    parser.add_argument("--expected-bin-sha256", default="",
                        help="goBinSha256 the evidence must bind to (fail-closed on mismatch)")
    parser.add_argument("--require-binding-match", action="store_true",
                        help="reject evidence whose recorded binary sha256 differs from the built binary")
    args = parser.parse_args()

    errors = []
    try:
        manifest = json.loads(args.ledger.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        print(f"SIGNED-STAGE SMOKE FAILED: cannot read ledger: {exc}", file=sys.stderr)
        return 2

    features = manifest.get("features") or []
    ids = [f.get("id") for f in features]
    if len(ids) != 28 or set(ids) != EXPECTED:
        errors.append(f"ledger must contain exactly F01-F28, got {len(ids)} id(s)")

    binding_details = []
    for feature in features:
        fid = feature.get("id", "?")
        if feature.get("status") not in SIGNED:
            errors.append(f"{fid}: status {feature.get('status')!r} is not signed")
        evidence = feature.get("evidence") or []
        if not evidence:
            errors.append(f"{fid}: no evidence files")
            continue
        run_seen = False
        record = {"id": fid, "evidenceCommit": "", "evidenceGoBinSha256": "",
                  "evidenceGeneratedAt": "", "bound": False}
        evidence_commit = ""
        evidence_sha = ""
        evidence_generated = ""
        for rel in evidence:
            path = REPO / rel
            if not path.is_file():
                errors.append(f"{fid}: evidence missing: {rel}")
                continue
            if path.name == "run.json":
                run_seen = True
                try:
                    run = _read_json(path)
                except json.JSONDecodeError as exc:
                    errors.append(f"{fid}: {rel} is not valid JSON: {exc}")
                    continue
                if run.get("fixture") != fid:
                    errors.append(f"{fid}: run.json names fixture {run.get('fixture')!r}")
                if run.get("rc") != 0:
                    errors.append(f"{fid}: run.json rc={run.get('rc')}")
                evidence_commit = str(run.get("productCommit") or "")
                evidence_sha = str(run.get("goBinSha256") or "")
                evidence_generated = str(run.get("generatedAt") or "")
            if path.name == "fixture-result.json":
                try:
                    result = _read_json(path)
                except json.JSONDecodeError as exc:
                    errors.append(f"{fid}: {rel} is not valid JSON: {exc}")
                    continue
                if result.get("fixture") != fid:
                    errors.append(f"{fid}: fixture-result.json names {result.get('fixture')!r}")
                # Cross-check run.json and fixture-result.json when both exist.
                if evidence_commit and str(result.get("productCommit") or "") != evidence_commit:
                    errors.append(f"{fid}: run.json productCommit {evidence_commit!r} != fixture-result "
                                  f"{result.get('productCommit')!r}")
                if evidence_sha and str(result.get("goBinSha256") or "") != evidence_sha:
                    errors.append(f"{fid}: run.json goBinSha256 {evidence_sha!r} != fixture-result "
                                  f"{result.get('goBinSha256')!r}")
                evidence_commit = evidence_commit or str(result.get("productCommit") or "")
                evidence_sha = evidence_sha or str(result.get("goBinSha256") or "")
                evidence_generated = evidence_generated or str(result.get("generatedAt") or "")
        if not run_seen:
            errors.append(f"{fid}: no run.json in evidence")

        record.update({"evidenceCommit": evidence_commit, "evidenceGoBinSha256": evidence_sha,
                       "evidenceGeneratedAt": evidence_generated})

        # Fail-closed binding checks.
        if args.expected_commit:
            if not evidence_commit:
                errors.append(f"{fid}: evidence does not record productCommit")
            elif evidence_commit != args.expected_commit:
                errors.append(f"{fid}: evidence commit {evidence_commit!r} != expected {args.expected_commit!r}")
        if args.expected_bin_sha256:
            if not evidence_sha:
                errors.append(f"{fid}: evidence does not record goBinSha256")
            elif evidence_sha != args.expected_bin_sha256:
                errors.append(f"{fid}: evidence goBinSha256 {evidence_sha[:16]}... != expected "
                              f"{args.expected_bin_sha256[:16]}...")
        if args.require_binding_match:
            missing = [f for f in BINDING_FIELDS
                       if not {"productCommit": evidence_commit, "goBinSha256": evidence_sha,
                               "generatedAt": evidence_generated}[f]]
            if missing:
                errors.append(f"{fid}: evidence missing binding fields: {','.join(missing)}")
        binding_details.append(record)

    go_bin = args.go_bin.resolve()
    built_sha = ""
    if not go_bin.is_file():
        errors.append(f"go binary not found: {go_bin}")
    else:
        built_sha = digest(go_bin)
        for argv in ([str(go_bin), "--help"], [str(go_bin), "version"]):
            res = subprocess.run(argv, text=True, capture_output=True, timeout=30)
            if res.returncode != 0:
                errors.append(f"{' '.join(argv)} exited {res.returncode}")
        version = subprocess.run([str(go_bin), "version"], text=True, capture_output=True, timeout=30)
        if "idleleo" not in version.stdout:
            errors.append("binary version does not identify idleleo")
        if args.require_binding_match:
            for record in binding_details:
                if record["evidenceGoBinSha256"] and record["evidenceGoBinSha256"] != built_sha:
                    errors.append(f"{record['id']}: evidence binary {record['evidenceGoBinSha256'][:16]}... "
                                  f"!= built binary {built_sha[:16]}...")
        for record in binding_details:
            record["bound"] = bool(record["evidenceGoBinSha256"]) and (
                not args.require_binding_match or record["evidenceGoBinSha256"] == built_sha)

    report = {
        "stage": "signed",
        "previewRun": False,
        "status": "NOT_APPLICABLE_SIGNED_LEDGER",
        "releaseAuthority": "NONE",
        "features": len(features),
        "ledgerSha256": digest(args.ledger) if args.ledger.is_file() else None,
        "goBinSha256": built_sha or None,
        "expectedCommit": args.expected_commit or None,
        "expectedBinSha256": args.expected_bin_sha256 or None,
        "bindingEnforced": bool(args.require_binding_match or args.expected_commit
                              or args.expected_bin_sha256),
        "evidenceBinding": binding_details,
        "errors": errors,
    }
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n")

    if errors:
        print("SIGNED-STAGE SMOKE FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 2
    print("SIGNED-STAGE SMOKE PASS: 28/28 signed, evidence present; binding checked when enforced")
    print("preview not run (signed ledger); release authority: NONE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
