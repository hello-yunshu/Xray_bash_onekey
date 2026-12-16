#!/usr/bin/env python3
"""Verify an Xray-owned Rill host contract against real source bytes.

Both contract schemas are accepted:

* v1: only the menu/reconfigure/uninstall integration surface (transitional
  host that cannot install a native helper chain).
* v2: integration + release surface, which is what a payload carrying native
  helpers and Canonical Pin v2 requires.

A contract is verified only against its own schema: a v1 contract may not drop
the release surface silently, and a v2 contract must cover both regions.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


REGIONS = {
    "install.sh#RILL_XRAY_AGENT_INTEGRATION": (
        b"# BEGIN RILL XRAY AGENT INTEGRATION",
        b"# END RILL XRAY AGENT INTEGRATION",
    ),
    "install.sh#RILL_XRAY_AGENT_RELEASE_SURFACE": (
        b"# BEGIN RILL XRAY AGENT RELEASE SURFACE",
        b"# END RILL XRAY AGENT RELEASE SURFACE",
    ),
}
INTEGRATION_SURFACE = "install.sh#RILL_XRAY_AGENT_INTEGRATION"
RELEASE_SURFACE = "install.sh#RILL_XRAY_AGENT_RELEASE_SURFACE"
BASE_KEYS = {"schemaVersion", "contract", "repository", "hostOwnedFiles", "semanticVersion", "digest"}


def host_surface(blob: bytes, name: str) -> bytes:
    begin, end = REGIONS[name]
    # Git may materialize this tracked shell file with CRLF on Windows hosts.
    # Hash the same logical source bytes on every platform.
    blob = blob.replace(b"\r\n", b"\n")
    start = blob.find(begin)
    if start < 0:
        raise SystemExit(f"host surface begin marker missing: {name}")
    end_marker = end + b"\n"
    end_at = blob.find(end_marker, start)
    if end_at < 0:
        raise SystemExit(f"host surface end marker missing: {name}")
    return blob[start : end_at + len(end_marker)]


def canonical_payload(contract: dict[str, object]) -> bytes:
    payload = {key: value for key, value in contract.items() if key != "digest"}
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def verify(repo: Path, contract_path: Path) -> str:
    try:
        contract = json.loads(contract_path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"invalid host contract: {exc}") from exc
    if set(contract) != BASE_KEYS:
        raise SystemExit(f"host contract keys mismatch: {sorted(contract)}")
    schema = contract["schemaVersion"]
    semantic = contract["semanticVersion"]
    if not isinstance(schema, int) or not isinstance(semantic, int):
        raise SystemExit("host contract versions must be integers")
    if (schema, semantic) not in {(1, 1), (2, 2)}:
        raise SystemExit(f"unsupported host contract version: schema={schema} semantic={semantic}")
    if contract["contract"] != "xray-rill-host-surface":
        raise SystemExit("unexpected host contract name")
    if contract["repository"] != "hello-yunshu/Xray_bash_onekey":
        raise SystemExit("unexpected host contract repository")
    expected_surfaces = {INTEGRATION_SURFACE} if schema == 1 else set(REGIONS)
    files = contract["hostOwnedFiles"]
    if not isinstance(files, dict) or set(files) != expected_surfaces:
        raise SystemExit(
            f"host contract surfaces mismatch for schema {schema}: {sorted(files) if isinstance(files, dict) else files}"
        )
    blob = (repo / "install.sh").read_bytes()
    for name in sorted(expected_surfaces):
        expected_sha = files[name]
        if not isinstance(expected_sha, str) or len(expected_sha) != 64:
            raise SystemExit(f"invalid host surface SHA-256: {name}")
        actual = hashlib.sha256(host_surface(blob, name)).hexdigest()
        if actual != expected_sha:
            raise SystemExit(f"host surface drift: {name} {actual} != {expected_sha}")
    expected_digest = contract["digest"]
    if not isinstance(expected_digest, str) or len(expected_digest) != 64:
        raise SystemExit("invalid host contract digest")
    actual_digest = hashlib.sha256(canonical_payload(contract)).hexdigest()
    if actual_digest != expected_digest:
        raise SystemExit(f"host contract digest mismatch: {actual_digest} != {expected_digest}")
    print(json.dumps({
        "contract": contract["contract"],
        "digest": actual_digest,
        "schemaVersion": schema,
        "semanticVersion": semantic,
    }, sort_keys=True))
    print("PASS: Rill host contract matches install.sh source")
    return actual_digest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--contract", type=Path)
    args = parser.parse_args()
    repo = args.repo.resolve()
    contract = (args.contract or repo / "repository_files/rill_integration/HOST_CONTRACT.json").resolve()
    verify(repo, contract)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
