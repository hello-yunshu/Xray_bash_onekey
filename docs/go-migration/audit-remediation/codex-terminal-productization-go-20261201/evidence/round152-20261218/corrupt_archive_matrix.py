#!/usr/bin/env python3
"""Round152 failure-path matrix: corrupted or missing backup archives.

Proves the product refuses to verify/restore tampered archives, leaves the
disposable root untouched, and keeps machine output stable across languages.

Boundary: sandbox root only; no systemd, listener or client data plane.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys

LANGS = ["zh", "en", "fr", "fa", "ru", "ko"]
ESC = bytes([27])
CONFIG_REL = "etc/idleleo/conf/xray/config.json"
UUID = "11111111-1111-4111-8111-111111111111"


def digest(value):
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def snapshot(root):
    records = {}
    for base, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(dirs + files):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root)
            stat = os.lstat(path)
            if os.path.islink(path):
                kind, value = "symlink", os.readlink(path)
            elif os.path.isdir(path):
                kind, value = "directory", None
            else:
                kind = "file"
                with open(path, "rb") as handle:
                    value = hashlib.sha256(handle.read()).hexdigest()
            records[rel] = {"type": kind, "sha256": value, "mode": oct(stat.st_mode & 0o7777)}
    return records


def make_root(root):
    if os.path.exists(root) and os.listdir(root):
        raise SystemExit(f"work root must be new or empty: {root}")
    for rel in ["etc/idleleo/v1", "etc/idleleo/conf/xray", "etc/idleleo/backup",
                "etc/idleleo/share/xray", "var/log/xray"]:
        os.makedirs(os.path.join(root, rel), exist_ok=True)
    config = json.dumps({
        "inbounds": [{"tag": "main", "port": 443, "protocol": "vless",
                      "settings": {"clients": [{"id": UUID, "email": "alice"}]},
                      "streamSettings": {"network": "raw", "security": "reality"}}],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    }, separators=(",", ":")).encode() + b"\n"
    with open(os.path.join(root, CONFIG_REL), "wb") as handle:
        handle.write(config)
    metadata = {
        "schemaVersion": 1, "activeEngine": "xray", "role": "node",
        "tls": "Reality", "transport": "raw", "runtimeConfigPath": CONFIG_REL,
        "runtimeSha256": hashlib.sha256(config).hexdigest(), "ownedResources": [],
        "updatedAt": "2026-12-18T00:00:00Z", "install": {"port": 443},
    }
    with open(os.path.join(root, "etc/idleleo/v1/metadata.json"), "w", encoding="utf-8") as handle:
        json.dump(metadata, handle)
    with open(os.path.join(root, ".idleleo-phase01-sandbox"), "w", encoding="utf-8") as handle:
        handle.write("I_ACCEPT_DISPOSABLE_SANDBOX\n")


def run(binary, root, lang, command):
    before = snapshot(root)
    proc = subprocess.run(
        [binary, "--root", root, "--lang", lang] + command,
        stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
        env=dict(os.environ, HOME=root, LC_ALL="C", LANG="C", TERM="dumb", NO_COLOR="1"),
    )
    after = snapshot(root)
    clean = lambda blob: blob.decode("utf-8", "replace").replace(root, "<sandbox-root>")
    return {
        "argv": [os.path.basename(binary), "--root", "<sandbox-root>", "--lang", lang]
        + [item.replace(root, "<sandbox-root>") for item in command],
        "rc": proc.returncode,
        "stdout": clean(proc.stdout),
        "stderr": clean(proc.stderr),
        "rawEsc": ESC in proc.stdout or ESC in proc.stderr,
        "changedPaths": sorted(p for p in set(before) | set(after) if before.get(p) != after.get(p)),
        "beforeSha": digest(before),
        "afterSha": digest(after),
    }


def corrupt(path):
    with open(path, "rb") as handle:
        body = bytearray(handle.read())
    offset = len(body) // 2
    body[offset] ^= 0xFF
    with open(path, "wb") as handle:
        handle.write(body)
    os.chmod(path, 0o600)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--source-head", required=True)
    args = parser.parse_args()
    for path in (args.work, args.out):
        if os.path.exists(path):
            raise SystemExit(f"refusing to reuse existing path: {path}")
    os.makedirs(args.work)
    os.makedirs(args.out)
    binary = os.path.abspath(args.bin)
    binary_sha = hashlib.sha256(open(binary, "rb").read()).hexdigest()

    results, failures_all = [], []
    for lang in LANGS:
        root = os.path.join(args.work, f"corrupt-{lang}")
        make_root(root)
        archive = os.path.join(root, "etc/idleleo/backup/valid.tar.gz")
        created = run(binary, root, lang, ["backup", "create", "--out", archive, "--json"])
        if created["rc"] != 0:
            failures_all.append(f"{lang}: fixture create rc={created['rc']}")
            continue
        corrupt(archive)
        corrupt_sha = hashlib.sha256(open(archive, "rb").read()).hexdigest()

        verify = run(binary, root, lang, ["backup", "verify", "--archive", archive])
        restore = run(binary, root, lang, ["backup", "restore", "--archive", archive, "--dry-run"])
        missing = run(binary, root, lang, ["backup", "verify", "--archive",
                                           os.path.join(root, "etc/idleleo/backup/absent.tar.gz")])
        failures = []
        for name, record in (("verify-corrupt", verify), ("restore-dry-run-corrupt", restore),
                             ("verify-missing", missing)):
            if record["rc"] == 0:
                failures.append(f"{lang}/{name}: rc=0 but archive is corrupt or missing")
            if record["changedPaths"]:
                failures.append(f"{lang}/{name}: unexpected writes {record['changedPaths'][:3]}")
            if record["rawEsc"]:
                failures.append(f"{lang}/{name}: raw ESC in non-interactive output")
            diagnostic = record["stderr"].strip().splitlines()[-1] if record["stderr"].strip() else ""
            if not diagnostic:
                failures.append(f"{lang}/{name}: no failure diagnostic on stderr")
            if name == "verify-missing" and "no such file or directory" not in diagnostic:
                failures.append(f"{lang}/{name}: missing-file diagnostic lost")
            if name != "verify-missing" and not ("flate: corrupt input" in diagnostic
                                                 or "archive/tar:" in diagnostic):
                failures.append(f"{lang}/{name}: corrupt-input diagnostic lost")
        if hashlib.sha256(open(archive, "rb").read()).hexdigest() != corrupt_sha:
            failures.append(f"{lang}: corrupt archive changed by read-only commands")
        failures_all += failures
        results.append({
            "lang": lang,
            "verdict": "PASS" if not failures else "FAIL",
            "failures": failures,
            "corruptArchiveSha256": corrupt_sha,
            "records": [
                {"case": "verify-corrupt", **verify},
                {"case": "restore-dry-run-corrupt", **restore},
                {"case": "verify-missing", **missing},
            ],
        })

    report = {
        "kind": "round152-corrupt-archive-refusal-matrix",
        "sourceHead": args.source_head,
        "binarySha256": binary_sha,
        "languages": LANGS,
        "cases": ["verify-corrupt", "restore-dry-run-corrupt", "verify-missing"],
        "results": results,
        "failures": failures_all,
        "verdict": "PASS" if not failures_all else "FAIL",
        "boundary": "Sandbox root only. Archives are created by the product, then one payload byte is flipped. No systemd unit, listener or client data plane exists; this proves refusal semantics, not live-node backup health.",
    }
    with open(os.path.join(args.out, "corrupt-matrix.json"), "w", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    print(json.dumps({"verdict": report["verdict"],
                      "records": sum(len(r["records"]) for r in results),
                      "failures": failures_all[:8]}, ensure_ascii=False))
    return 0 if not failures_all else 1


if __name__ == "__main__":
    sys.exit(main())
