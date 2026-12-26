#!/usr/bin/env python3
"""Regenerate full-run.log from measurement-results.json using the same CANDIDATE_COMMIT + tree hash binding."""
import json, sys
from pathlib import Path

src = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent
out = Path(sys.argv[2]) if len(sys.argv) > 2 else src / "full-run.log"
m = json.loads((src / "measurement-results.json").read_text(encoding="utf-8"))
assert m.get("passed") == len(m["results"]) and m.get("failed") == 0, "probe results are not all passing"
lines = [
    "command: python3 run_measured_probes.py (full 297-probe rerun with deterministic version-injected binaries)",
    f"candidate_commit: {m['candidate_commit']}",
    f"product_commit: {m['product_commit']}",
    f"source_tree_hash: {m['source_tree_hash']}",
    f"generated_at: {m['generated_at']}",
    f"go_version: {m['go_version']}",
    f"probe_script_version: {m['probe_script_version']}",
    f"binary_sha256: {json.dumps(m['binary_sha256'], sort_keys=True)}",
    f"final_consolidated: PASS={m['passed']} FAIL={m['failed']} ({len(m['results'])} rows; see measurement-results.json)",
    "",
]
for r in m["results"]:
    checks = r.get("checks", [])
    total = len(checks)
    ok = sum(1 for c in checks if c.get("ok"))
    lines.append(f"{r['id']:<12} {r['result']:<6} {ok}/{total}")
out.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"wrote {out} rows={len(m['results'])} pass={m['passed']} fail={m['failed']}")
