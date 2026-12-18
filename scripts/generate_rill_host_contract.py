#!/usr/bin/env python3
"""Generate the Xray-owned Rill host contract.

Contract v2 hashes two stable host-owned surfaces:

* ``RILL_XRAY_AGENT_INTEGRATION`` -- the menu/reconfigure/uninstall/observer
  glue that boots and freezes the agent around host transactions.
* ``RILL_XRAY_AGENT_RELEASE_SURFACE`` -- the trusted helper selection,
  bundle/helper download+verification, trusted extraction, the documented
  legacy release path and the Rill detection used by the normal update flow.

Only those marker regions are hashed, so unrelated installer, README,
translation and CI changes keep the host identity stable while real host-glue
changes stay observable.  The contract describes the host ABI and trust flow;
it never records per-release payload digests (that would make the two
repositories chase each other's commit SHAs).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "install.sh"
CONTRACT = ROOT / "repository_files/rill_integration/HOST_CONTRACT.json"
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
SCHEMA_VERSION = 2
SEMANTIC_VERSION = 2


def host_surface(blob: bytes, begin: bytes, end: bytes) -> bytes:
    # Git may materialize this tracked shell file with CRLF on Windows hosts.
    # Keep generated identities stable across checkout platforms.
    blob = blob.replace(b"\r\n", b"\n")
    start = blob.find(begin)
    if start < 0:
        raise SystemExit(f"host surface begin marker missing: {begin!r}")
    end_marker = end + b"\n"
    if blob.find(end_marker, start) < 0:
        raise SystemExit(f"host surface end marker missing: {end!r}")
    if blob.count(begin) != 1 or blob.count(end_marker) != 1:
        raise SystemExit(f"host surface markers must appear exactly once: {begin!r}")
    return blob[start : blob.find(end_marker, start) + len(end_marker)]


def build_contract() -> dict[str, object]:
    blob = INSTALL.read_bytes()
    surfaces = {
        name: hashlib.sha256(host_surface(blob, begin, end)).hexdigest()
        for name, (begin, end) in REGIONS.items()
    }
    return {
        "schemaVersion": SCHEMA_VERSION,
        "contract": "xray-rill-host-surface",
        "repository": "hello-yunshu/Xray_bash_onekey",
        "hostOwnedFiles": surfaces,
        "semanticVersion": SEMANTIC_VERSION,
    }


def main() -> int:
    contract = build_contract()
    payload = json.dumps(contract, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    contract["digest"] = hashlib.sha256(payload).hexdigest()
    CONTRACT.parent.mkdir(parents=True, exist_ok=True)
    CONTRACT.write_text(json.dumps(contract, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    print(f"wrote {CONTRACT} ({contract['digest'][:12]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
