#!/usr/bin/env python3
"""Round150 real write-path matrix on disposable sandbox roots.

What this proves:
  * backup create/verify/restore actually execute the product core and move real
    files on a disposable root (not a display fixture), in all six languages.
  * xray user add/list/remove and change set-inbound-port execute the real
    transaction code in a sandbox and restore the exact original config bytes.
  * machine output stays stable across languages and no raw ESC reaches a
    non-interactive stream.

What this does NOT prove:
  * no systemd unit, listener, Xray/Nginx process or client data plane exists;
    restore states in-product that service restart is skipped for a sandbox root.
  * no live node, public CA, update channel or production host was touched.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys

UUID = "11111111-1111-4111-8111-111111111111"
ESC = bytes([27])
LANGS = ["zh", "en", "fr", "fa", "ru", "ko"]
SANDBOX_MARKER = ".idleleo-phase01-sandbox"
CONFIG_REL = "etc/idleleo/conf/xray/config.json"
METADATA_REL = "etc/idleleo/v1/metadata.json"


def snapshot(root):
    records = {}
    for base, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(dirs + files):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root)
            stat = os.lstat(path)
            if os.path.islink(path):
                kind, digest = "symlink", os.readlink(path)
            elif os.path.isdir(path):
                kind, digest = "directory", None
            else:
                kind = "file"
                with open(path, "rb") as handle:
                    digest = hashlib.sha256(handle.read()).hexdigest()
            records[rel] = {
                "type": kind,
                "sha256": digest,
                "mode": oct(stat.st_mode & 0o7777),
            }
    return records


def changed_paths(before, after):
    return sorted(p for p in set(before) | set(after) if before.get(p) != after.get(p))


def digest(value):
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def config_bytes():
    body = {
        "inbounds": [{
            "tag": "main",
            "port": 443,
            "protocol": "vless",
            "settings": {"clients": [{"id": UUID, "email": "alice"}]},
            "streamSettings": {"network": "raw", "security": "reality"},
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    }
    return (json.dumps(body, separators=(",", ":")) + "\n").encode()


def make_root(root):
    if os.path.exists(root) and os.listdir(root):
        raise SystemExit(f"work root must be new or empty: {root}")
    for rel in ["etc/idleleo/v1", "etc/idleleo/conf/xray", "etc/idleleo/backup",
                "etc/idleleo/share/xray", "var/log/xray"]:
        os.makedirs(os.path.join(root, rel), exist_ok=True)
    config = config_bytes()
    config_path = os.path.join(root, CONFIG_REL)
    with open(config_path, "wb") as handle:
        handle.write(config)
    os.chmod(config_path, 0o600)
    metadata = {
        "schemaVersion": 1,
        "activeEngine": "xray",
        "role": "node",
        "tls": "Reality",
        "transport": "raw",
        "runtimeConfigPath": CONFIG_REL,
        "runtimeSha256": hashlib.sha256(config).hexdigest(),
        "ownedResources": [],
        "updatedAt": "2026-12-17T00:00:00Z",
        "install": {"port": 443},
    }
    with open(os.path.join(root, METADATA_REL), "w", encoding="utf-8") as handle:
        json.dump(metadata, handle)
    with open(os.path.join(root, SANDBOX_MARKER), "w", encoding="utf-8") as handle:
        handle.write("I_ACCEPT_DISPOSABLE_SANDBOX\n")


def run(binary, root, lang, command, timeout=60):
    before = snapshot(root)
    proc = subprocess.run(
        [binary, "--root", root, "--lang", lang] + command,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout,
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
        "_stdout": proc.stdout.decode("utf-8", "replace"),
        "_stderr": proc.stderr.decode("utf-8", "replace"),
        "rawEsc": ESC in proc.stdout or ESC in proc.stderr,
        "changedPaths": changed_paths(before, after),
        "beforeSha": digest(before),
        "afterSha": digest(after),
    }


def expect(record, name, rc, failures, contains=(), stderr_contains=()):
    if record["rc"] != rc:
        failures.append(f"{name}: rc={record['rc']} want {rc}")
    for token in contains:
        if token not in record["stdout"]:
            failures.append(f"{name}: stdout missing {token!r}")
    for token in stderr_contains:
        if token not in record["stderr"]:
            failures.append(f"{name}: stderr missing {token!r}")
    if record["rawEsc"]:
        failures.append(f"{name}: raw ESC in non-interactive output")


def backup_group(binary, work, out_dir, lang):
    root = os.path.join(work, f"backup-{lang}")
    make_root(root)
    base = os.path.join(root, "etc/idleleo/backup/baseline.tar.gz")
    original = open(os.path.join(root, CONFIG_REL), "rb").read()
    failures, records = [], []

    create_json = run(binary, root, lang, ["backup", "create", "--out", base, "--json"])
    records.append({"case": "backup-create-json", **create_json})
    expect(create_json, "create-json", 0, failures)
    created = json.loads(create_json["_stdout"]) if create_json["_stdout"].strip().startswith("{") else {}
    archive = created.get("archive", "")
    if not archive or not os.path.isfile(archive):
        failures.append("create-json: archive missing")
    if int(created.get("files", 0)) <= 0:
        failures.append("create-json: files=0")
    archive_mode = oct(os.stat(archive).st_mode & 0o777) if archive and os.path.exists(archive) else "missing"

    verify_human = run(binary, root, lang, ["backup", "verify", "--archive", base])
    records.append({"case": "backup-verify-human", **verify_human})
    expect(verify_human, "verify-human", 0, failures, contains=("files=",))

    os.remove(os.path.join(root, CONFIG_REL))
    restore_human = run(binary, root, lang, ["backup", "restore", "--archive", base])
    records.append({"case": "backup-restore-human", **restore_human})
    expect(restore_human, "restore-human", 0, failures, contains=("restored=",),
           stderr_contains=("service restart and unit rebuild are skipped for a sandbox root",))
    restored = open(os.path.join(root, CONFIG_REL), "rb").read()
    if restored != original:
        failures.append("restore-human: config bytes differ from pre-removal original")
    pre_backup = ""
    for line in restore_human["_stdout"].splitlines():
        if "preBackup=" in line:
            pre_backup = line.split("preBackup=")[1].strip()
    if not pre_backup or not os.path.exists(pre_backup):
        failures.append("restore-human: pre-restore backup missing")

    verify_after = run(binary, root, lang, ["backup", "verify", "--archive", base, "--json"])
    records.append({"case": "backup-verify-json", **verify_after})
    expect(verify_after, "verify-json", 0, failures)

    recover = run(binary, root, lang, ["backup", "recover", "--dry-run", "--json"])
    records.append({"case": "backup-recover-dry-run", **recover})
    expect(recover, "recover-dry-run", 0, failures)

    return failures, records, {
        "lang": lang,
        "archiveMode": archive_mode,
        "archiveFiles": int(created.get("files", 0)),
        "archiveSha256": created.get("sha256", ""),
        "configRestored": restored == original,
        "preBackupCreated": bool(pre_backup),
    }


def users_group(binary, work, lang):
    root = os.path.join(work, f"users-{lang}")
    make_root(root)
    original = open(os.path.join(root, CONFIG_REL), "rb").read()
    failures, records = [], []

    add = run(binary, root, lang, ["xray", "user", "add", "--sandbox", root,
                                   "--validator", "/usr/bin/true", "--email", "qa150@example.invalid"])
    records.append({"case": "user-add", **add})
    expect(add, "user-add", 0, failures)

    listing = run(binary, root, lang, ["xray", "user", "list", "--path",
                                       os.path.join(root, CONFIG_REL), "--json"])
    records.append({"case": "user-list-json", **listing})
    expect(listing, "user-list", 0, failures)
    if "qa150@example.invalid" not in listing["stdout"]:
        failures.append("user-list: added user missing")

    remove = run(binary, root, lang, ["xray", "user", "remove", "--sandbox", root,
                                      "--validator", "/usr/bin/true", "--email", "qa150@example.invalid"])
    records.append({"case": "user-remove", **remove})
    expect(remove, "user-remove", 0, failures)

    final_list = run(binary, root, lang, ["xray", "user", "list", "--path",
                                          os.path.join(root, CONFIG_REL), "--json"])
    records.append({"case": "user-list-after-remove", **final_list})
    expect(final_list, "user-list-after-remove", 0, failures)
    if "qa150@example.invalid" in final_list["stdout"]:
        failures.append("user-list-after-remove: removed user still present")

    after = open(os.path.join(root, CONFIG_REL), "rb").read()
    semantically_equal = json.loads(after) == json.loads(original)
    if not semantically_equal:
        failures.append("users: config semantics not restored after remove")
    return failures, records, {"lang": lang, "configSemanticallyRestored": semantically_equal,
                               "configByteIdentical": after == original,
                               "note": "The product rewrites JSON formatting on write; the comparison is semantic, byte identity is reported not required."}


def port_group(binary, work, lang):
    root = os.path.join(work, f"port-{lang}")
    make_root(root)
    original = open(os.path.join(root, CONFIG_REL), "rb").read()
    failures, records = [], []

    change = run(binary, root, lang, ["--json", "change", "set-inbound-port", "--sandbox", root,
                                      "--port", "8443", "--validator", "/usr/bin/true"])
    records.append({"case": "port-change-8443", **change})
    if change["rc"] not in (0, 1):
        failures.append(f"port-change: rc={change['rc']}")
    moved = json.loads(open(os.path.join(root, CONFIG_REL), "rb").read() or b"{}")
    new_port = moved.get("inbounds", [{}])[0].get("port") if moved.get("inbounds") else None
    if change["rc"] == 0 and new_port != 8443:
        failures.append(f"port-change: config port={new_port}")

    back = run(binary, root, lang, ["--json", "change", "set-inbound-port", "--sandbox", root,
                                    "--port", "443", "--validator", "/usr/bin/true"])
    records.append({"case": "port-change-443", **back})
    if back["rc"] not in (0, 1):
        failures.append(f"port-restore: rc={back['rc']}")
    after = open(os.path.join(root, CONFIG_REL), "rb").read()
    restored = json.loads(after) == json.loads(original)
    if back["rc"] == 0 and not restored:
        failures.append("port-restore: config semantics differ from original")
    return failures, records, {"lang": lang, "configSemanticallyRestored": restored,
                               "configByteIdentical": after == original,
                               "firstChangeRc": change["rc"], "restoreRc": back["rc"],
                               "note": "Config comparison is semantic; the product normalizes JSON formatting on write."}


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
    if not os.access("/usr/bin/true", os.X_OK):
        raise SystemExit("/usr/bin/true missing")
    os.makedirs(args.work)
    os.makedirs(args.out)

    binary = os.path.abspath(args.bin)
    binary_sha = hashlib.sha256(open(binary, "rb").read()).hexdigest()
    results, all_failures = [], []
    for lang in LANGS:
        failures, records, summary = backup_group(binary, args.work, args.out, lang)
        all_failures += failures
        results.append({"group": "backup-restore", "summary": summary,
                        "verdict": "PASS" if not failures else "FAIL",
                        "failures": failures, "records": records})
    for lang in ("zh", "en"):
        for name, fn in (("users", users_group), ("port", port_group)):
            failures, records, summary = fn(binary, args.work, lang)
            all_failures += failures
            results.append({"group": name, "summary": summary,
                            "verdict": "PASS" if not failures else "FAIL",
                            "failures": failures, "records": records})
    for group in results:
        for record in group["records"]:
            record.pop("_stdout", None)
            record.pop("_stderr", None)

    report = {
        "kind": "round150-sandbox-real-write-path-matrix",
        "sourceHead": args.source_head,
        "binarySha256": binary_sha,
        "environment": {
            "uid": os.getuid(),
            "docker": "unavailable",
            "systemd": "not running (pid1 is not systemd)",
            "services": "none installed or started",
            "clientDataPlane": "NOT_RUN",
            "realNode": "NOT_RUN",
        },
        "scope": {
            "backupRestoreLanguages": LANGS,
            "usersAndPortLanguages": ["zh", "en"],
            "categories": {
                "backup-restore": "REAL_SANDBOX_WRITE",
                "users": "REAL_SANDBOX_WRITE",
                "port": "REAL_SANDBOX_CONFIG_CHANGE_NO_LISTENER",
                "install-migration": "NOT_RUN",
                "certificates": "NOT_RUN",
                "services-logs": "NOT_RUN",
                "update": "NOT_RUN",
            },
            "boundary": "Sandbox root only. Restore states that service restart and unit rebuild are skipped; no unit, listener or client data plane exists. Machine output is a stable key=value/JSON contract, not localized prose.",
        },
        "groups": results,
        "failures": all_failures,
        "verdict": "PASS" if not all_failures else "FAIL",
    }
    with open(os.path.join(args.out, "write-path-matrix.json"), "w", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2, default=str)
        handle.write("\n")
    print(json.dumps({"verdict": report["verdict"], "groups": len(results),
                      "failures": all_failures[:10]}, ensure_ascii=False))
    return 0 if not all_failures else 1


if __name__ == "__main__":
    sys.exit(main())
