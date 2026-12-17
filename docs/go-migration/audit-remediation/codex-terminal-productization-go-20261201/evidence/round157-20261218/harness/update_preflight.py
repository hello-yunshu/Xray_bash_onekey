#!/usr/bin/env python3
"""P1-B read-only update-preflight evidence.

The trusted release key is a production secret, so a genuinely signed manifest
cannot be produced here. This matrix therefore proves the fail-closed half of
the contract on a controlled local manifest (missing / malformed / wrong-prefix
/ untrusted-key signature) and records one run under the documented
IDLELEO_RELEASE_PUBKEY_FILE test seam to show the signature gate can be passed
without claiming a production signature. It never writes to the root and the
URL points at a nonexistent local path, so no download can occur.

Outputs p1b-update-preflight.json plus raw/*.stdout.log|stderr.log.
"""

import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def t(messages, lang, key, *args):
    msg = messages[key]["translations"][lang]
    return msg % args if args else msg


def snapshot(root):
    out = {}
    for base, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            full = os.path.join(base, name)
            rel = os.path.relpath(full, root)
            st = os.lstat(full)
            h = hashlib.sha256()
            with open(full, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            out[rel] = {"sha256": h.hexdigest(), "mode": oct(st.st_mode & 0o7777), "size": st.st_size}
    return out


def changed(before, after):
    return sorted(set(before) ^ set(after)) + [p for p in sorted(set(before) & set(after)) if before[p] != after[p]]


def manifest(sig=None):
    body = {
        "schemaVersion": 1,
        "component": "xray",
        "version": "99.0.0",
        "sha256": "0" * 64,
        "sizeBytes": 1024,
        # A local absolute path that does not exist: if the signature gate ever
        # let this through, the read would fail loudly and still write nothing.
        "url": "/nonexistent/round157/artifact",
    }
    if sig is not None:
        body["signature"] = sig
    return body


def canonical(obj):
    clone = dict(obj)
    clone.pop("signature", None)
    return json.dumps(clone, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def openssl_sign(key_pem, payload):
    with open(key_pem + ".payload", "wb") as fh:
        fh.write(payload)
    out = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", key_pem, "-rawin",
                          "-in", key_pem + ".payload"], capture_output=True)
    if out.returncode != 0:
        raise RuntimeError("openssl sign failed: " + out.stderr.decode(errors="replace"))
    return out.stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--template", required=True)
    args = ap.parse_args()
    with open(os.path.join(args.repo, "internal/i18n/catalog.json"), encoding="utf-8") as fh:
        messages = json.load(fh)["messages"]
    os.makedirs(os.path.join(args.evidence, "raw"), exist_ok=True)

    work = os.path.join(args.work, "p1b")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)

    key_pem = os.path.join(work, "test-anchor.key")
    pub_pem = os.path.join(work, "test-anchor.pub.pem")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key_pem],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", key_pem, "-pubout", "-out", pub_pem],
                   check=True, capture_output=True)

    cases = []
    unsigned = manifest()
    cases.append({"id": "p1b-unsigned", "lang": "zh", "doc": unsigned,
                  "why": "manifest has no signature"})
    cases.append({"id": "p1b-unsigned", "lang": "en", "doc": unsigned,
                  "why": "manifest has no signature"})
    for lang in ("zh", "en", "fr", "fa", "ru", "ko"):
        cases.append({"id": "p1b-untrusted-key", "lang": lang,
                      "doc": manifest("ed25519:" + base64.b64encode(os.urandom(64)).decode()),
                      "why": "structurally valid Ed25519 signature from an untrusted key"})
    cases.append({"id": "p1b-wrong-prefix", "lang": "zh",
                  "doc": manifest("sha256:deadbeef"), "why": "unsupported signature prefix"})
    cases.append({"id": "p1b-malformed-json", "lang": "en", "raw": b"{not json", "why": "manifest is not JSON"})
    cases.append({"id": "p1b-missing-file", "lang": "en", "missing": True, "why": "manifest source does not exist"})

    # Test-anchor case: signature is valid under a locally generated key that is
    # supplied through the product's documented test seam. It must pass the
    # signature gate and then stop at the (nonexistent, local) artifact read.
    signed_doc = manifest()
    sig = openssl_sign(key_pem, canonical(signed_doc))
    signed_doc["signature"] = "ed25519:" + base64.b64encode(sig).decode()
    for lang in ("zh", "en"):
        cases.append({"id": "p1b-test-anchor-signature-passes", "lang": lang, "doc": signed_doc,
                      "why": "valid signature under IDLELEO_RELEASE_PUBKEY_FILE test anchor",
                      "anchor": pub_pem, "expect_nonzero": True})

    results = []
    for case in cases:
        root = os.path.join(work, "roots", case["id"] + "-" + case["lang"])
        shutil.copytree(args.template, root, symlinks=True)
        mpath = os.path.join(work, "manifests", case["id"] + "-" + case["lang"] + ".json")
        os.makedirs(os.path.dirname(mpath), exist_ok=True)
        if case.get("missing"):
            mpath = os.path.join(work, "manifests", "does-not-exist.json")
        elif "raw" in case:
            with open(mpath, "wb") as fh:
                fh.write(case["raw"])
        else:
            with open(mpath, "w", encoding="utf-8") as fh:
                json.dump(case["doc"], fh, ensure_ascii=False)
        before = snapshot(root)
        env = dict(os.environ)
        if case.get("anchor"):
            env["IDLELEO_RELEASE_PUBKEY_FILE"] = case["anchor"]
        cmd = [args.binary, "--root", root, "--lang", case["lang"], "update", "preflight",
               "--component", "xray", "--manifest", mpath, "--json"]
        run = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)
        after = snapshot(root)
        diffs = changed(before, after)
        text = run.stdout + run.stderr
        assertions = []

        if case["id"] == "p1b-test-anchor-signature-passes":
            assertions.append({
                "name": "signature gate passed under test anchor",
                "ok": "signature verification failed" not in text and "manifest has no signature" not in text,
                "detail": "the run must not report a signature error",
            })
            assertions.append({
                "name": "stops at local artifact read",
                "ok": run.returncode != 0,
                "detail": "rc=%r; no artifact exists at the controlled URL" % (run.returncode,),
            })
        else:
            assertions.append({
                "name": "rejected with manifest exit code 3",
                "ok": run.returncode == 3,
                "detail": "rc=%r" % (run.returncode,),
            })
            prefix = t(messages, case["lang"], "cli.component.update.errorSummary", "xray", "") .split("%")[0].strip()
            assertions.append({
                "name": "localized error summary",
                "ok": prefix in text,
                "detail": "expected localized prefix %r for cli.component.update.errorSummary" % (prefix,),
            })
        assertions.append({
            "name": "root unchanged (read-only)",
            "ok": diffs == [],
            "detail": "changed=%r" % (diffs,),
        })
        verdict = "PASS" if all(a["ok"] for a in assertions) else "FAIL"
        raw_name = "%s-%s" % (case["id"], case["lang"])
        with open(os.path.join(args.evidence, "raw", raw_name + ".stdout.txt"), "w", encoding="utf-8") as fh:
            fh.write(run.stdout)
        with open(os.path.join(args.evidence, "raw", raw_name + ".stderr.txt"), "w", encoding="utf-8") as fh:
            fh.write(run.stderr)
        results.append({
            "id": case["id"], "part": "P1-B", "lang": case["lang"], "why": case["why"],
            "command": " ".join(cmd[:1] + ["--root", "<root>"] + cmd[3:]),
            "actualRc": run.returncode, "verdict": verdict, "assertions": assertions,
            "changedPaths": diffs,
            "rawLog": "raw/" + raw_name + ".stdout.txt",
            "anchor": "TEST_ANCHOR_OVERRIDE" if case.get("anchor") else "production embedded key",
        })
        print("%-42s %s" % (raw_name, verdict), flush=True)
        shutil.rmtree(root, ignore_errors=True)

    summary = {"total": len(results), "pass": sum(1 for r in results if r["verdict"] == "PASS"),
               "fail": sum(1 for r in results if r["verdict"] == "FAIL")}
    payload = {
        "schemaVersion": 1, "round": "round157-20261218", "part": "P1-B",
        "summary": summary, "cases": results,
        "notRun": [{
            "item": "positive preflight with production-signed manifest",
            "status": "BLOCKED",
            "reason": "the release Ed25519 private key is a production secret and is not available in this sandbox; "
                      "signing one locally would not be a production signature",
        }],
    }
    with open(os.path.join(args.evidence, "p1b-update-preflight.json"), "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True)
    print(json.dumps(summary, sort_keys=True))
    return 0 if summary["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
