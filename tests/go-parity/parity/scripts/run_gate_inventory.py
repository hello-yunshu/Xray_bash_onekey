#!/usr/bin/env python3
"""Re-runnable executor for the F01-F28 release-gate ledger.

This runner never edits the gate and never edits the ledger:

* the pinned Bash oracle commit and its install.sh bytes are verified first,
* the Go manager is source-built from a clean checkout (no opaque binary),
* every fixture runs through the same `python3 -I Fxx_test.py --go-bin --bash-repo`
  contract the release gate uses, with the same 240 s ceiling,
* one JSON summary plus the fixtures' own raw logs are written under --out.

Exit codes intentionally mirror the fixture contract instead of the gate:
0 every executed item PASSed, 1 at least one FAIL, 4 at least one BLOCKED and
no FAIL. A BLOCKED item is an environment gap, never a pass.
"""
import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# L0 oracle baseline: Bash release v3.3.7 (commit 380175139a0...). The old
# v3.3.6 pin 3b2a5045... is unavailable as a local Git object in this sandbox;
# evidence captured against it remains historical and must be re-run on the
# frozen final HEAD (audit item H-01).
PIN = '380175139a0cae4bcad6f4ce4e0bd3b9006a87fc'
# install.sh bytes pinned with v3.3.7 (sha256 of `git show 380175139a0:install.sh`).
INSTALL_SH_SHA256 = '9341cd58e5656fe6a16f73e6ab2caafff1771c9b78d3ee43047f585c09c6cc22'
FIXTURE_TIMEOUT = 240
EXPECTED = [f'F{i:02d}' for i in range(1, 29)]

# A: no privileged host state is required (sandbox root only).
# B: root / systemd / a real engine binary is required, so a CI runner,
#    container or VM is the minimum truthful environment.
CLASS = {
    'F01': 'B', 'F02': 'B', 'F03': 'B', 'F04': 'B',
    'F05': 'B', 'F06': 'B', 'F07': 'A', 'F08': 'A',
    'F09': 'A', 'F10': 'A', 'F11': 'B', 'F12': 'B',
    'F13': 'A', 'F14': 'B', 'F15': 'B', 'F16': 'B',
    'F17': 'B', 'F18': 'A', 'F19': 'B', 'F20': 'B',
    'F21': 'B', 'F22': 'B', 'F23': 'A', 'F24': 'A',
    'F25': 'B', 'F26': 'B', 'F27': 'B', 'F28': 'B',
}
# Short statement of what the fixture needs beyond a plain shell.
REQUIRES = {
    'F01': 'root + systemd + xray + curl + outbound loopback network',
    'F02': 'root + jq + real xray for -test',
    'F03': 'root + jq + real xray for -test',
    'F04': 'root + jq + real xray -test + nginx -t',
    'F05': 'root + nginx with stream module',
    'F06': 'root (marked sandbox root)',
    'F07': 'sandbox root only',
    'F08': 'sandbox root only (stub xray records argv)',
    'F09': 'sandbox root + nginx -t',
    'F10': 'sandbox root + nginx -t',
    'F11': 'root + systemd + journald',
    'F12': 'root + systemd helpers + openssl + in-process ACME v2 CA',
    'F13': 'sandbox root + loopback HTTP manifest',
    'F14': 'root + systemctl + openssl + loopback release origin',
    'F15': 'root + jq + setpriv + real xray StatsService',
    'F16': 'root + setpriv + loopback GeoData origin',
    'F17': 'root + real UDP DNS + iptables shims',
    'F18': 'sandbox root only',
    'F19': 'root (legacy roots)',
    'F20': 'root + real /etc/fail2ban + fail2ban-client',
    'F21': 'root + systemd + real xray',
    'F22': 'root + bash + jq + setpriv',
    'F23': 'sandbox root only (six .mo catalogs)',
    'F24': 'sandbox root only',
    'F25': 'root + setpriv (sandboxed /proc/sys files)',
    'F26': 'root (legacy root)',
    'F27': 'root (sandbox root)',
    'F28': 'root + real xray binary',
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def run(cmd, **kwargs):
    kwargs.setdefault('capture_output', True)
    kwargs.setdefault('text', True)
    kwargs.setdefault('timeout', 180)
    return subprocess.run([str(x) for x in cmd], **kwargs)


def git(repo, *args):
    return run(['git', '-C', repo, *args])


def verify_bash_pin(repo):
    repo = repo.resolve()
    if not (repo / 'install.sh').is_file():
        raise SystemExit(f'BLOCKED: {repo} has no install.sh')
    head = git(repo, 'rev-parse', 'HEAD').stdout.strip()
    if head != PIN:
        raise SystemExit(f'BLOCKED: bash oracle HEAD {head} != pinned {PIN}')
    dirty = git(repo, 'status', '--porcelain', '--untracked-files=all', '--', 'install.sh').stdout.strip()
    if dirty:
        raise SystemExit('BLOCKED: bash oracle install.sh is dirty')
    digest = sha256(repo / 'install.sh')
    if digest != INSTALL_SH_SHA256:
        raise SystemExit(f'BLOCKED: install.sh sha256 {digest} != pinned {INSTALL_SH_SHA256}')
    return {'commit': head, 'installShSha256': digest}


def verify_go_source(repo, allow_dirty=False):
    repo = repo.resolve()
    status = git(repo, 'status', '--porcelain', '--untracked-files=all').stdout.strip()
    if status and not allow_dirty:
        raise SystemExit('BLOCKED: Go source checkout is dirty; evidence must bind to a commit')
    head = git(repo, 'rev-parse', 'HEAD').stdout.strip()
    return {'commit': head, 'dirty': bool(status),
            'dirtyPaths': status.splitlines() if status else []}


def build_manager(repo, out_dir):
    binary = out_dir / 'bin' / 'idleleo'
    binary.parent.mkdir(parents=True, exist_ok=True)
    build = run(['go', 'build', '-mod=vendor', '-trimpath', '-o', binary, './cmd/idleleo'],
                cwd=repo, env={**os.environ, 'CGO_ENABLED': '0'}, timeout=600)
    if build.returncode:
        raise SystemExit(f'BLOCKED: idleleo build failed: {build.stderr}')
    return {'path': str(binary), 'sha256': sha256(binary),
            'recipe': 'CGO_ENABLED=0 go build -mod=vendor -trimpath -o bin/idleleo ./cmd/idleleo'}


def binary_provenance(path):
    """Read the go build stamp so a supplied binary is still bound to a commit."""
    r = run(['go', 'version', '-m', path], timeout=60)
    info = {'stamp': (r.stdout or r.stderr).strip(), 'commit': '', 'modified': None}
    for line in info['stamp'].splitlines():
        fields = line.strip().split('\t')
        if len(fields) == 2 and fields[0] == 'build' and '=' in fields[1]:
            key, _, value = fields[1].partition('=')
            if key == 'vcs.revision':
                info['commit'] = value
            elif key == 'vcs.modified':
                info['modified'] = value
    return info


def environment_facts():
    facts = {
        'hostname': platform.node(),
        'machine': platform.machine(),
        'kernel': platform.release(),
        'python': platform.python_version(),
        'euid': os.geteuid(),
        'systemd': 'absent',
        'osRelease': '',
        'tools': {},
    }
    try:
        facts['osRelease'] = Path('/etc/os-release').read_text().strip().splitlines()[0]
    except OSError:
        pass
    if shutil.which('systemctl'):
        r = run(['systemctl', 'is-system-running'], timeout=20)
        facts['systemd'] = (r.stdout or r.stderr).strip() or f'rc={r.returncode}'
    for tool, args in (('go', ['version']), ('xray', ['version']), ('nginx', ['-v']),
                       ('jq', ['--version']), ('openssl', ['version']),
                       ('fail2ban-client', ['--version']), ('setpriv', ['--version'])):
        path = shutil.which(tool)
        if not path:
            facts['tools'][tool] = None
            continue
        r = run([path, *args], timeout=20)
        text = ((r.stdout or '') + (r.stderr or '')).strip().splitlines()
        facts['tools'][tool] = {'path': path, 'version': text[0] if text else '', 'sha256': sha256(Path(path))}
    return facts


def failure_reason(stdout, stderr):
    lines = [ln for ln in ((stderr or '') + '\n' + (stdout or '')).splitlines() if ln.startswith('FAIL ')]
    if lines:
        return lines[0][:400]
    tail = (stderr or stdout or '').strip().splitlines()
    return tail[-1][:400] if tail else ''


def _passed_count(stdout):
    """Read `== F07: 12 passed, 0 failed, 3s ==` without trusting a fixed width."""
    import re
    m = re.search(r'^==\s+\w+:\s+(\d+)\s+passed,\s+(\d+)\s+failed', stdout or '', re.M)
    return int(m.group(1)) if m else None


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--go-bin', type=Path, help='existing idleleo binary; otherwise build from --native-go-dir')
    p.add_argument('--native-go-dir', type=Path, default=ROOT.parents[2])
    p.add_argument('--bash-repo', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--only', help='comma separated feature ids')
    p.add_argument('--timeout', type=int, default=FIXTURE_TIMEOUT + 20)
    p.add_argument('--label', default='')
    p.add_argument('--product-commit', default='', help='expected vcs.revision of a supplied binary')
    p.add_argument('--allow-dirty', action='store_true',
                   help='development only: record a dirty tree instead of refusing; never for authoritative evidence')
    a = p.parse_args()

    out = a.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / 'bin').mkdir(exist_ok=True)

    bash = verify_bash_pin(a.bash_repo)
    if a.go_bin is None:
        source = verify_go_source(a.native_go_dir, a.allow_dirty)
        manager = build_manager(a.native_go_dir.resolve(), out)
    else:
        stamp = binary_provenance(a.go_bin)
        if stamp['modified'] == 'true' and not a.allow_dirty:
            raise SystemExit('BLOCKED: supplied binary was built from a dirty tree (vcs.modified=true)')
        if a.product_commit and stamp['commit'] and stamp['commit'] != a.product_commit:
            raise SystemExit(f'BLOCKED: binary vcs.revision {stamp["commit"]} != --product-commit {a.product_commit}')
        source = {'commit': stamp['commit'] or a.product_commit or 'unknown',
                  'dirty': stamp['modified'] == 'true', 'dirtyPaths': [], 'stamp': stamp['stamp']}
        manager = {'path': str(a.go_bin.resolve()), 'sha256': sha256(a.go_bin),
                   'recipe': 'pre-built (supplied)', 'provenance': stamp}
        if a.go_bin.resolve() != (out / 'bin' / 'idleleo').resolve():
            shutil.copy2(a.go_bin, out / 'bin' / 'idleleo')

    ids = [x.strip() for x in a.only.split(',')] if a.only else EXPECTED
    unknown = [x for x in ids if x not in EXPECTED]
    if unknown:
        raise SystemExit(f'unknown fixture ids: {unknown}')

    env_base = {**os.environ, 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8'}
    env_base.pop('IDLELEO_PREVIEW_EVIDENCE', None)

    started = datetime.now(timezone.utc)
    results = []
    for fid in ids:
        fixture = ROOT / 'features' / f'{fid}_test.py'
        ev = out / fid
        ev.mkdir(parents=True, exist_ok=True)
        env = {**env_base, 'IDLELEO_PREVIEW_EVIDENCE': str(ev)}
        begin = datetime.now(timezone.utc)
        timed_out = False
        try:
            r = subprocess.run([sys.executable, '-I', str(fixture), '--go-bin', manager['path'],
                                '--bash-repo', str(a.bash_repo.resolve())],
                               cwd=ev, env=env, capture_output=True, text=True, timeout=a.timeout)
            rc, stdout, stderr = r.returncode, r.stdout, r.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            rc = 124
            stdout = exc.stdout.decode('utf-8', 'replace') if isinstance(exc.stdout, bytes) else (exc.stdout or '')
            stderr = exc.stderr.decode('utf-8', 'replace') if isinstance(exc.stderr, bytes) else (exc.stderr or '')
        seconds = round((datetime.now(timezone.utc) - begin).total_seconds(), 2)
        (ev / 'stdout.txt').write_text(stdout or '', encoding='utf-8')
        (ev / 'stderr.txt').write_text(stderr or '', encoding='utf-8')
        (ev / 'rc.txt').write_text(f'{rc}\n', encoding='utf-8')
        # Evidence binding: each run.json records the product commit the binary
        # came from, the binary sha256, and a UTC timestamp, so a later smoke can
        # detect evidence produced by an old commit/old binary instead of trusting
        # the self-reported rc alone (audit item H-03).
        (ev / 'run.json').write_text(json.dumps({
            'fixture': fid, 'rc': rc, 'seconds': seconds, 'timedOut': timed_out,
            'productCommit': source['commit'] if source else 'unknown',
            'goBinSha256': manager['sha256'],
            'generatedAt': datetime.now(timezone.utc).isoformat(),
        }, ensure_ascii=False) + '\n', encoding='utf-8')
        blocked = rc == 2 and 'UNSUPPORTED_ENVIRONMENT' in ((stdout or '') + (stderr or ''))
        passed_count = _passed_count(stdout)
        # rc=0 with no recorded assertions is a missing-record gap, not PASS.
        no_records = rc == 0 and (passed_count is None or passed_count <= 0)
        status = 'FAIL' if no_records else ('PASS' if rc == 0 else ('BLOCKED' if blocked else 'FAIL'))
        results.append({
            'id': fid, 'class': CLASS[fid], 'requires': REQUIRES[fid], 'rc': rc,
            'status': status, 'seconds': seconds, 'timedOut': timed_out,
            'failureReason': ('' if status == 'PASS' else ('no assertion records: missing evidence is not PASS' if no_records else failure_reason(stdout, stderr))),
            'evidenceDir': str(ev.relative_to(out)),
            'passed': passed_count,
        })
        print(f'{fid} {status}{"" if status == "PASS" else ": " + results[-1]["failureReason"][:160]}', flush=True)

    stats = {k: sum(1 for x in results if x['status'] == k) for k in ('PASS', 'FAIL', 'BLOCKED')}
    summary = {
        'schemaVersion': 1,
        'label': a.label,
        'generatedAt': datetime.now(timezone.utc).isoformat(),
        'startedAt': started.isoformat(),
        # I-02/I-10 baseline note: published rc.2 artifacts do not include fixes
        # merged after rc.2; older snapshot docs record the v3.3.6 Bash baseline
        # and the 0.2.0-phase04 built-in version. Those historical records must
        # not be read as the current acceptance status.
        'baselineNote': 'Published rc.2 artifacts predate later main fixes; historical snapshots record old baseline v3.3.6 / 0.2.0-phase04 and are not current acceptance evidence.',
        'productCommit': source['commit'] if source else 'pre-built',
        'bashOracle': bash,
        'manager': manager,
        'environment': environment_facts(),
        'fixtureTimeoutSeconds': a.timeout,
        'gateCriteria': 'unmodified: check_release_gate.py runs the same fixtures; '
                        'PASS requires rc=0, rc=2+UNSUPPORTED_ENVIRONMENT is BLOCKED, anything else is FAIL',
        'results': results,
        'stats': stats,
        'releaseAuthority': 'NONE — this runner produces evidence only; check_release_gate.py in protected CI remains authoritative',
    }
    (out / 'summary.json').write_text(json.dumps(summary, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')

    lines = ['# Gate executor run', '',
             f'- product commit: `{summary["productCommit"]}`',
             f'- idleleo sha256: `{manager["sha256"]}`',
             f'- bash oracle: `{bash["commit"]}` / install.sh `{bash["installShSha256"]}`',
             f'- environment: {summary["environment"]["osRelease"]}; systemd={summary["environment"]["systemd"]}; euid={summary["environment"]["euid"]}',
             f'- generated: {summary["generatedAt"]}', '',
             '| item | class | status | rc | s | requires |', '|---|---|---|---|---|---|']
    for x in results:
        lines.append(f'| {x["id"]} | {x["class"]} | {x["status"]} | {x["rc"]} | {x["seconds"]} | {x["requires"]} |')
    lines += ['', f'PASS={stats["PASS"]} FAIL={stats["FAIL"]} BLOCKED={stats["BLOCKED"]}', '']
    (out / 'summary.md').write_text('\n'.join(lines), encoding='utf-8')

    checks = []
    for f in sorted(out.rglob('*')):
        if f.is_file() and f.name != 'checksums.sha256':
            checks.append(f'{sha256(f)}  {f.relative_to(out)}')
    (out / 'checksums.sha256').write_text('\n'.join(checks) + '\n', encoding='utf-8')

    print(f'PASS={stats["PASS"]} FAIL={stats["FAIL"]} BLOCKED={stats["BLOCKED"]}')
    if stats['FAIL']:
        return 1
    if stats['BLOCKED']:
        return 4
    return 0


if __name__ == '__main__':
    sys.exit(main())
