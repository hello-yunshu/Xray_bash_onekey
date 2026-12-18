#!/usr/bin/env bash
# R3 release dry run: prove the immutable Release input set a publish would
# consume -- asset names, the three native helpers, the canonical manifest and
# the Canonical Pin -- without publishing, tagging or bumping anything.
#
# This mirrors the pin/manifest/helper assertions of
# .github/workflows/publish-shell-version.yml. Those assertions are only
# executed by a real release, so without this dry run a broken asset path could
# survive until the first release attempt.
#
# Run: bash .github/test/test_rill_release_pin_dryrun.sh [canonical-agent-dir]

set -uo pipefail

REPO_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
CANONICAL=${1:-${REPO_DIR}/rill-canonical}

[[ -d "${CANONICAL}" ]] || { echo "missing canonical checkout: ${CANONICAL}" >&2; exit 99; }
PIN="${REPO_DIR}/repository_files/rill_integration/RILL_CANONICAL_PIN.json"
AGENT_INTEGRATION="${CANONICAL}/integrations/xray_bash_onekey"

gate() { # pin-file integration-dir repo-dir
    python3 - "$@" <<'PY'
import hashlib, json, pathlib, re, subprocess, sys

pin_path, integration, repo = (pathlib.Path(arg) for arg in sys.argv[1:4])
pin = json.loads(pin_path.read_text())
manifest = json.loads((integration / "CANONICAL_MANIFEST.json").read_text())
commit = pin.get("canonicalCommit")
failures = []


def check(label, condition, detail=""):
    if condition:
        print(f"  PASS: {label}")
    else:
        print(f"  FAIL: {label} {detail}")
        failures.append(label)


check("pin carries a full canonical commit",
      isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit or "") is not None, commit or "")
head = subprocess.check_output(["git", "-C", str(integration.parents[1]), "rev-parse", "HEAD"], text=True).strip()
check("canonical checkout is the pinned commit", head == commit, f"{head} != {commit}")
check("pin digest equals the canonical manifest digest",
      pin.get("canonicalDigest") == manifest.get("canonicalDigest"))

bundle = hashlib.sha256((repo / "assets/rill-xray-agent-xray-bundle.tar.gz").read_bytes()).hexdigest()
check("Xray bundle digest matches the manifest", manifest.get("bundleSha256") == bundle, bundle)
check("Xray bundle digest matches the pin", pin.get("bundleSha256") == bundle, bundle)

triples = ("x86_64-linux-musl", "aarch64-linux-musl", "arm-linux-musleabihf")
helpers = pin.get("nativeHelpers") or {}
check("pin schema 2 covers exactly the three targets",
      pin.get("schemaVersion") == 2 and set(helpers) == set(triples))
for triple in triples:
    entry = helpers.get(triple, {})
    check(f"{triple}: asset name is canonical",
          entry.get("asset") == f"rill-xray-agent-install-{triple}", entry.get("asset"))
    rel = f"native/zig/{triple}/bin/rill-xray-agent-install"
    check(f"{triple}: manifest records the helper identity", manifest["files"].get(rel) == entry.get("sha256"))
    real = integration / "assets/zig" / triple / "bin/rill-xray-agent-install"
    check(f"{triple}: helper bytes exist at the release path", real.is_file(), str(real))
    if real.is_file():
        actual = hashlib.sha256(real.read_bytes()).hexdigest()
        check(f"{triple}: helper bytes match the pin", actual == entry.get("sha256"), actual)

install = (repo / "install.sh").read_text()
floor_match = re.search(r'^RILL_NATIVE_HELPER_MIN_VERSION="([^"]+)"$', install, re.M)
check("installer declares the native helper floor", floor_match is not None)
shell_version = re.search(r'^shell_version="([0-9][0-9.]*)"$', install, re.M).group(1)
canonical = re.fullmatch(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})", shell_version)
check("current shell version is canonical", canonical is not None, shell_version)
if floor_match and canonical:
    parse = lambda value: tuple(int(part) for part in value.split("."))
    channel = "native" if parse(shell_version) >= parse(floor_match.group(1)) else "legacy"
    print(f"  PASS: shell {shell_version} -> {channel} channel (floor {floor_match.group(1)})")
    check("pin schema satisfies the channel",
          channel == "legacy" or pin.get("schemaVersion") == 2,
          f"schema {pin.get('schemaVersion')} cannot serve the {channel} channel")

sys.exit(1 if failures else 0)
PY
}

OUT=$(gate "${PIN}" "${AGENT_INTEGRATION}" "${REPO_DIR}")
rc=$?
printf '%s\n' "${OUT}"
PASS=$(grep -c '^  PASS:' <<<"${OUT}")
FAIL=$(grep -c '^  FAIL:' <<<"${OUT}")
[[ ${rc} -eq 0 ]] || FAIL=$((FAIL + 1))

# A wrong expectation must be detected: this is what makes the dry run real.
TAMPERED=$(mktemp -d)
trap 'rm -rf "${TAMPERED}"' EXIT
jq '.nativeHelpers["x86_64-linux-musl"].sha256 = ("0" * 64)' "${PIN}" >"${TAMPERED}/pin.json"
if gate "${TAMPERED}/pin.json" "${AGENT_INTEGRATION}" "${REPO_DIR}" >/dev/null 2>&1; then
    printf '  FAIL: a wrong pinned helper digest was not detected\n'
    FAIL=$((FAIL + 2))
else
    printf '  PASS: a wrong pinned helper digest is detected\n'
    PASS=$((PASS + 1))
fi

printf '\n%d passed, %d failed\n' "${PASS}" "${FAIL}"
[[ "${FAIL}" == 0 ]]
