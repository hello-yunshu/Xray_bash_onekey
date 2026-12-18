#!/usr/bin/env python3
"""Round151 read-only path matrix on a disposable sandbox root.

Covers categories that do not need systemd: certificate status (present and
missing), log read, and ops summary aggregation, in all six languages.

Boundary: the root is synthetic; no unit, listener, client data plane or public
CA exists. Service fields must stay explicitly unknown, never healthy.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys

LANGS = ["zh", "en", "fr", "fa", "ru", "ko"]
ESC = bytes([27])
CONFIG_REL = "etc/idleleo/conf/xray/config.json"
CERT_REL = "etc/idleleo/certs/qa.crt"
KEY_REL = "etc/idleleo/certs/qa.key"
LOG_REL = "var/log/xray/access.log"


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
    for rel in ["etc/idleleo/v1", "etc/idleleo/conf/xray", "etc/idleleo/certs",
                "etc/idleleo/backup", "var/log/xray"]:
        os.makedirs(os.path.join(root, rel), exist_ok=True)
    config = b'{"inbounds":[],"outbounds":[{"protocol":"freedom","tag":"direct"}]}\n'
    with open(os.path.join(root, CONFIG_REL), "wb") as handle:
        handle.write(config)
    metadata = {
        "schemaVersion": 1,
        "activeEngine": "xray",
        "role": "node",
        "tls": "TLS",
        "transport": "ws",
        "runtimeConfigPath": CONFIG_REL,
        "runtimeSha256": hashlib.sha256(config).hexdigest(),
        "ownedResources": [],
        "updatedAt": "2026-12-17T00:00:00Z",
        "install": {"port": 443},
    }
    with open(os.path.join(root, "etc/idleleo/v1/metadata.json"), "w", encoding="utf-8") as handle:
        json.dump(metadata, handle)
    with open(os.path.join(root, ".idleleo-phase01-sandbox"), "w", encoding="utf-8") as handle:
        handle.write("I_ACCEPT_DISPOSABLE_SANDBOX\n")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", os.path.join(root, KEY_REL), "-out", os.path.join(root, CERT_REL),
         "-days", "5", "-subj", "/CN=localhost"],
        check=True, capture_output=True, timeout=60,
    )
    with open(os.path.join(root, LOG_REL), "w", encoding="utf-8") as handle:
        handle.write("2026-12-17 10:00:00 [info] synthetic read-only line\n")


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

    cases = [
        ("cert-status-json", ["xray", "cert", "status", "--cert", CERT_REL, "--key", KEY_REL, "--json"], 0),
        ("cert-status-human", ["xray", "cert", "status", "--cert", CERT_REL, "--key", KEY_REL], 0),
        ("cert-status-missing", ["xray", "cert", "status", "--cert", "etc/idleleo/certs/missing.crt"], 0),
        ("logs-show-access", ["xray", "logs", "show", "--kind", "access", "--lines", "3"], 0),
        ("ops-summary-json", ["ops", "summary", "--json"], 0),
    ]

    results, failures_all = [], []
    for lang in LANGS:
        root = os.path.join(args.work, f"readonly-{lang}")
        make_root(root)
        records, failures = [], []
        for name, command, want_rc in cases:
            record = run(binary, root, lang, command)
            record["case"] = name
            records.append(record)
            if record["rc"] != want_rc:
                failures.append(f"{lang}/{name}: rc={record['rc']} want {want_rc}")
            if record["rawEsc"]:
                failures.append(f"{lang}/{name}: raw ESC in non-interactive output")
            if record["changedPaths"]:
                failures.append(f"{lang}/{name}: unexpected writes {record['changedPaths'][:3]}")
            if name == "cert-status-json":
                payload = json.loads(record["stdout"])
                if not payload.get("keyPresent"):
                    failures.append(f"{lang}/{name}: keyPresent false")
                if int(payload.get("certificate", {}).get("remainingDays", -1)) < 0:
                    failures.append(f"{lang}/{name}: remainingDays missing")
            if name == "cert-status-missing" and "state=missing" not in record["stdout"]:
                failures.append(f"{lang}/{name}: missing state not reported")
            if name == "logs-show-access" and "synthetic read-only line" not in record["stdout"]:
                failures.append(f"{lang}/{name}: log content missing")
            if name == "ops-summary-json":
                payload = json.loads(record["stdout"])
                service = payload.get("status", {}).get("service", {})
                if service.get("xray") != "sandbox-not-queried":
                    failures.append(f"{lang}/{name}: service state not explicitly unknown: {service.get('xray')}")
        verdict = "PASS" if not failures else "FAIL"
        failures_all += failures
        results.append({"lang": lang, "verdict": verdict, "failures": failures, "records": records})

    report = {
        "kind": "round151-sandbox-readonly-path-matrix",
        "sourceHead": args.source_head,
        "binarySha256": binary_sha,
        "environment": {
            "uid": os.getuid(),
            "systemd": "not running",
            "docker": "unavailable",
            "services": "none installed; service state must stay explicitly unknown",
            "root": "disposable synthetic root with a local self-signed certificate",
        },
        "scope": {
            "categories": {
                "certificates": "READ_ONLY_STATUS_ONLY; public ACME and renewal remain NOT_RUN",
                "services-logs": "LOG_FILE_READ_ONLY; rotation/clean and unit lifecycle remain NOT_RUN",
                "ops-summary": "READ_ONLY_AGGREGATION; service fields must stay sandbox-not-queried",
            },
            "boundary": "No public CA, no systemd unit, no listener, no client data plane; the certificate is local and self-signed.",
        },
        "languages": LANGS,
        "cases": [name for name, _, _ in cases],
        "results": results,
        "failures": failures_all,
        "verdict": "PASS" if not failures_all else "FAIL",
    }
    out = os.path.join(args.out, "readonly-matrix.json")
    with open(out, "w", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    print(json.dumps({"verdict": report["verdict"], "languages": len(results),
                      "records": sum(len(r["records"]) for r in results),
                      "failures": failures_all[:8]}, ensure_ascii=False))
    return 0 if not failures_all else 1


if __name__ == "__main__":
    sys.exit(main())
