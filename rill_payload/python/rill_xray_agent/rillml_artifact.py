"""RillML prebuilt ``rill-runtime`` artifact resolver and consumption layer.

Downstream policy (read-only consumption, never rebuild):

  - Only the upstream ``hello-yunshu/rill-ml`` signed release index is trusted.
  - Platform selection is deterministic and fail-closed: unknown OS / CPU / libc
    never silently selects a wrong-ABI binary.
  - Only ``channel == stable``, matching OS+arch, matching libc artifact id
    (``rill-runtime`` = GNU/glibc, ``rill-runtime-musl`` = musl) and a compatible
    ``runtimeApiVersion`` is selected.
  - The index Ed25519 signature is verified (pure stdlib, see rillml_ed25519).
  - Every downloaded asset is re-verified by size + SHA-256; a mismatch fails
    closed and never activates.
  - Activation is atomic with a previous-good ``rollback`` preserved; a failed
    probe never replaces the current runtime.
  - No Cargo / cargo-zigbuild / cross-compile happens here, ever.

Production keeps RillML inactive (``nativeRuntimeSupported=false`` /
``supportedRuntime=portable-python``); this module makes the capability
available and fully testable without enabling it.
"""
from __future__ import annotations

import grp
import contextlib
import fcntl
import hashlib
import json
import os
import selectors
import platform
import re
import secrets
import signal
import shutil
import subprocess
import sys
import stat
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .canonical import atomic_write_bytes, canonical_bytes, read_json
from . import rillml_ed25519
from .safe_fs import reject_ancestor_symlinks
from .errors import UnsafePathError

# --- upstream release contract (may be overridden for tests / mirror) ---
# The production integration is frozen to the audited RillML release.  Do not
# follow the mutable promotion pointer here: changing it can silently move a
# consumer to a different runtime than the version recorded in provenance.
STABLE_INDEX_URL = (
    'https://github.com/hello-yunshu/rill-ml/releases/download/'
    'v1.5.3/stable-index.json'
)
CANDIDATE_INDEX_URL = (
    'https://github.com/hello-yunshu/rill-ml/releases/download/'
    'local-ai-candidate/candidate-index.json'
)
DEFAULT_PUBLISHER_KEY_ID = 'rillml-examples-2026-001'
DEFAULT_PUBLIC_KEY_HEX = (
    '29fd1fc2f22bd7e405aec167ff0a0d8de'
    '791f011c415075d4c5f9f64fd93fc2e'
)
# Rotation overlap: old key remains trusted for historical immutable indexes
# (including the pinned v1.5.3 release); new indexes use the 002 key. Each
# publisherKeyId is bound to exactly one public key.
DEFAULT_PUBLISHER_KEYS = {
    'rillml-examples-2026-001': DEFAULT_PUBLIC_KEY_HEX,
    'rillml-examples-2026-002': (
        '20ca447b4659b7f7fd8ae1eb3f74f4f6'
        '320c51b6c192857d6c54d921186eaf31'
    ),
}
# Release-index schema v3 is the current signed contract (adds ``targetLibc``).
# The consumer pins to the exact set it has audited; a future v4 is reviewed
# before being added, never auto-accepted (the index is a security boundary).
# No installed v2 cache exists in production, so only v3 is accepted.
SUPPORTED_INDEX_SCHEMAS = frozenset({3})
SUPPORTED_API_VERSION = 2
RUNTIME_ID_GNU = 'rill-runtime'
RUNTIME_ID_MUSL = 'rill-runtime-musl'
MODEL_ARTIFACT_ID = 'rillml.example.default'
HANDLER_ARTIFACT_ID = 'rillml.echo.handler'

# The unprivileged Runtime (User=rill-xray-agent) only ever READS the managed
# tree to reflect the verified runtime over IPC (§P0-16). Root keeps write
# ownership; group members get read/traverse via the shared service group,
# matching the root_txn pattern (0640 state + 0750/2750 dirs + binary).
RILL_GROUP = 'rill-xray-agent'
_RILLML_ROOT_MODE = 0o2750
_RILLML_BIN_MODE = 0o750
_RILLML_STATE_MODE = 0o640

# --- bounds / security ---
MAX_INDEX_BYTES = 512 * 1024
MAX_ARTIFACT_BYTES = 128 * 1024 * 1024
MAX_SAFE_INTEGER = 2**53 - 1
MAX_IPC_LINE_BYTES = 1024 * 1024
FORBIDDEN_URL_SCHEMES = frozenset({'file', 'data', 'javascript', 'ftp', 'blob'})
LOCALHOST_HOSTS = frozenset({'localhost', '127.0.0.1', '::1', '0.0.0.0'})
SHA256_RE = re.compile(r'^[a-f0-9]{64}$')
_LOCKS_GUARD = threading.Lock()
_LOCKS = {}
_LOCK_LOCAL = threading.local()
ID_RE = re.compile(r'^[A-Za-z0-9._-]{1,128}$')
STABLE_SEMVER_RE = re.compile(r'^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$')

# Host normalization maps *local* naming onto the upstream target names used by
# the signed stable index. It is NOT an upstream support-matrix declaration: a
# target is only usable when the signed index actually contains a matching
# artifact (fail-closed discovery per spec §7).
_ARCH_NORMALIZE = {
    'x86_64': 'x86_64', 'amd64': 'x86_64', 'x64': 'x86_64',
    'aarch64': 'aarch64', 'arm64': 'aarch64',
    'riscv64': 'riscv64', 'riscv64gc': 'riscv64',
    'armv7': 'armv7', 'armv7l': 'armv7', 'armhf': 'armv7',
    's390x': 's390x',
    'powerpc64le': 'powerpc64le', 'ppc64le': 'powerpc64le',
    'loongarch64': 'loongarch64', 'loong64': 'loongarch64',
}
_OS_MAP = {'linux': 'linux', 'darwin': 'macos', 'win32': 'windows'}
_MUSL_LOADERS = (
    '/lib/ld-musl-x86_64.so.1', '/lib/ld-musl-aarch64.so.1',
    '/lib/ld-musl-armhf.so.1',
)
_GLIBC_LOADERS = (
    '/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2',
    '/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1',
)


class RillMLError(Exception):
    """Base error for RillML artifact consumption failures."""


class RillMLUnsupported(RillMLError):
    """Platform or release channel has no usable prebuilt artifact (fail-closed)."""


class RillMLValidationError(RillMLError):
    """Index / artifact metadata or checksum/signature verification failed."""


class RillMLDownloadError(RillMLError):
    """Artifact could not be fetched."""


class RillMLProbeError(RillMLError):
    """Runtime binary did not pass startup / IPC handshake compatibility."""


def _validate_https_url(url, *, allow_localhost=False):
    """Strict HTTPS-only URL policy for anything fetched from the index."""
    if not isinstance(url, str) or not url:
        raise RillMLValidationError('artifact URL must be a non-empty string')
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() in FORBIDDEN_URL_SCHEMES:
        raise RillMLValidationError(f'forbidden URL scheme: {url!r}')
    if parsed.scheme != 'https':
        raise RillMLValidationError(f'artifact URL must use https: {url!r}')
    if not parsed.hostname:
        raise RillMLValidationError(f'artifact URL must have a host: {url!r}')
    if parsed.username or parsed.password:
        raise RillMLValidationError(f'artifact URL must not embed credentials: {url!r}')
    if parsed.fragment:
        raise RillMLValidationError(f'artifact URL must not contain a fragment: {url!r}')
    host = parsed.hostname.lower().strip('[]')
    if host in LOCALHOST_HOSTS and not allow_localhost:
        raise RillMLValidationError(f'artifact URL must not point at localhost: {url!r}')


def detect_platform():
    """Deterministic, fail-closed host identity -> {'os','arch','libc'}.

    Raises :class:`RillMLUnsupported` when any component is unknown or (on
    Linux) the libc/ABI cannot be positively identified - never guesses.
    """
    osname = _OS_MAP.get(sys.platform)
    if osname is None:
        raise RillMLUnsupported(f'unsupported OS platform: {sys.platform!r}')
    machine = platform.machine().lower()
    arch = _ARCH_NORMALIZE.get(machine)
    if arch is None:
        raise RillMLUnsupported(f'unsupported CPU architecture: {machine!r}')
    libc = None
    if osname == 'linux':
        libc = _detect_linux_libc()
        if libc is None:
            raise RillMLUnsupported(
                'unable to positively identify Linux libc (glibc vs musl); '
                'failing closed rather than guessing an ABI')
    return {'os': osname, 'arch': arch, 'libc': libc}


def _detect_linux_libc():
    """Return 'gnu' | 'musl' | None. Evidence-based only; None means unknown."""
    try:
        result = subprocess.run(
            ['ldd', '--version'], capture_output=True, text=True, timeout=5)
        combined = (result.stdout + result.stderr).lower()
        if 'musl' in combined:
            return 'musl'
        if 'glibc' in combined:
            return 'gnu'
    except (OSError, subprocess.SubprocessError):
        pass
    if os.path.exists('/etc/alpine-release'):
        return 'musl'
    if any(os.path.exists(c) for c in _MUSL_LOADERS):
        return 'musl'
    if any(os.path.exists(c) for c in _GLIBC_LOADERS):
        return 'gnu'
    return None


def canonical_index_bytes(payload):
    """Canonical JSON (sorted keys, compact) - matches the upstream signer."""
    return canonical_bytes(payload)


def parse_release_index(text, *, trusted_key_id=None, public_key_hex=None,
                        channel='stable'):
    """Parse and cryptographically verify a signed RillML release index.

    Returns the verified ``payload`` dict. Fails closed on malformed JSON,
    missing/malformed signature, Ed25519 mismatch, unknown publisher, schema
    version mismatch or an unexpected release channel.
    """
    try:
        envelope = json.loads(text)
    except (ValueError, TypeError) as exc:
        raise RillMLValidationError(f'release index is not valid JSON: {exc}') from exc
    if not isinstance(envelope, dict):
        raise RillMLValidationError('release index envelope must be an object')
    payload = envelope.get('payload')
    signature = envelope.get('signature')
    if not isinstance(payload, dict):
        raise RillMLValidationError('release index payload missing or invalid')
    if not isinstance(signature, str):
        raise RillMLValidationError('release index signature missing or invalid')
    if trusted_key_id is None and public_key_hex is None:
        key_id = payload.get('publisherKeyId')
        if not isinstance(key_id, str) or key_id not in DEFAULT_PUBLISHER_KEYS:
            raise RillMLValidationError(
                f'release index publisherKeyId {key_id!r} is not trusted')
        pub_hex = DEFAULT_PUBLISHER_KEYS[key_id]
    else:
        key_id = trusted_key_id or DEFAULT_PUBLISHER_KEY_ID
        pub_hex = public_key_hex or DEFAULT_PUBLIC_KEY_HEX
    if not rillml_ed25519.verify_hex(pub_hex, canonical_index_bytes(payload), signature):
        raise RillMLValidationError('release index Ed25519 signature verification failed')
    if payload.get('schemaVersion') not in SUPPORTED_INDEX_SCHEMAS:
        raise RillMLValidationError(
            f'release index schemaVersion {payload.get("schemaVersion")!r} '
            f'not in supported schemas {sorted(SUPPORTED_INDEX_SCHEMAS)}')
    if payload.get('publisherKeyId') != key_id:
        raise RillMLValidationError(
            f'release index publisherKeyId {payload.get("publisherKeyId")!r} '
            f'!= trusted {key_id!r}')
    if channel and payload.get('channel') != channel:
        raise RillMLValidationError(
            f'release index channel {payload.get("channel")!r} != required {channel!r}')
    artifacts = payload.get('artifacts')
    if not isinstance(artifacts, list) or not artifacts:
        raise RillMLValidationError('release index has no artifacts')
    for artifact in artifacts:
        _validate_artifact_shape(artifact)
    return payload


_ARTIFACT_COMMON_FIELDS = ('kind', 'id', 'version', 'url', 'sha256')


def _validate_artifact_shape(artifact):
    if not isinstance(artifact, dict):
        raise RillMLValidationError('artifact entry must be an object')
    kind = artifact.get('kind')
    if kind not in ('runtime', 'model', 'handler', 'pm-adapter'):
        raise RillMLValidationError(f'unknown artifact kind {artifact.get("kind")!r}')
    # Common fields every artifact kind must carry.
    for key in _ARTIFACT_COMMON_FIELDS:
        value = artifact.get(key)
        if not isinstance(value, str) or not value:
            raise RillMLValidationError(f'artifact missing/invalid field {key!r}')
    if not SHA256_RE.match(artifact['sha256']):
        raise RillMLValidationError('artifact sha256 must be 64 lowercase hex chars')
    if not STABLE_SEMVER_RE.fullmatch(artifact['version']):
        raise RillMLValidationError(
            f'artifact version must be stable X.Y.Z: {artifact["version"]!r}')
    if (isinstance(artifact.get('size'), bool)
            or not isinstance(artifact.get('size'), int)
            or not 0 <= artifact['size'] <= MAX_SAFE_INTEGER):
        raise RillMLValidationError(
            'artifact size must be a non-negative safe integer')
    _validate_https_url(artifact['url'])
    # Kind-specific fields: runtime and pm-adapter entries are platform-bound
    # (targetOs/targetArch; Linux additionally carries targetLibc in schema v3).
    # Model / handler entries in the real stable index carry no target fields.
    if kind in ('runtime', 'pm-adapter'):
        for key in ('targetOs', 'targetArch'):
            value = artifact.get(key)
            if not isinstance(value, str) or not value:
                raise RillMLValidationError(
                    f'{kind} artifact missing/invalid field {key!r}')
        if artifact.get('targetOs') == 'linux':
            libc = artifact.get('targetLibc')
            if libc not in ('gnu', 'musl'):
                raise RillMLValidationError(
                    f'linux {kind} artifact missing/invalid targetLibc (gnu|musl)')
        if kind == 'pm-adapter':
            if not isinstance(artifact.get('pmAdapterProtocolVersion'), int):
                raise RillMLValidationError(
                    'pm-adapter artifact pmAdapterProtocolVersion must be an integer')
        else:
            if not isinstance(artifact.get('runtimeApiVersion'), int):
                raise RillMLValidationError(
                    'runtime artifact runtimeApiVersion must be an integer')
    elif kind == 'model':
        if not isinstance(artifact.get('runtimeApiVersion'), int):
            raise RillMLValidationError(
                'model artifact runtimeApiVersion must be an integer')
    elif kind == 'handler':
        if not isinstance(artifact.get('runtimeApiVersion'), int):
            raise RillMLValidationError(
                'handler artifact runtimeApiVersion must be an integer')
        if not isinstance(artifact.get('handlerApiVersion'), int):
            raise RillMLValidationError(
                'handler artifact handlerApiVersion must be an integer')
        if not isinstance(artifact.get('minRuntimeVersion'), str) or not artifact[
                'minRuntimeVersion']:
            raise RillMLValidationError(
                'handler artifact missing/invalid minRuntimeVersion')


def runtime_artifact_id(libc):
    """Map a detected libc/ABI to the stable artifact id used by the index."""
    return RUNTIME_ID_MUSL if libc == 'musl' else RUNTIME_ID_GNU


def _semver_key(version):
    """Parse the stable consumer version form (X.Y.Z) into a comparable key."""
    if not STABLE_SEMVER_RE.fullmatch(str(version)):
        raise RillMLValidationError(
            f'unsupported stable semantic version: {version!r}')
    return tuple(int(part) for part in str(version).split('.'))


def load_expected_release_version(provenance_path=None):
    """Read the current audited upstream release from local provenance."""
    path = (Path(provenance_path) if provenance_path is not None else
            Path(__file__).resolve().parents[2] / 'PROVENANCE' / 'upstream.json')
    try:
        document = json.loads(path.read_text(encoding='utf-8'))
        version = document['rillMl']['version']
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise RillMLValidationError(
            f'failed to read audited RillML release provenance: {path}') from exc
    _semver_key(version)
    return version


def select_runtime_artifact(payload, *, target_os, target_arch, libc,
                            api_version=SUPPORTED_API_VERSION, channel='stable'):
    """Deterministically select the single matching prebuilt runtime artifact.

    Raises :class:`RillMLValidationError` (never guesses) on a wrong channel,
    wrong OS/arch/libc, incompatible API or ambiguous/missing match.
    """
    if channel and payload.get('channel') != channel:
        raise RillMLValidationError(
            f'release channel {payload.get("channel")!r} != required {channel!r}')
    wanted_id = runtime_artifact_id(libc)
    matches = []
    reasons = []
    for artifact in payload.get('artifacts', []):
        if artifact.get('kind') != 'runtime':
            continue
        if artifact.get('targetOs') != target_os:
            reasons.append(f'os={artifact.get("targetOs")}')
            continue
        if artifact.get('targetArch') != target_arch:
            reasons.append(f'arch={artifact.get("targetArch")}')
            continue
        # Schema v3 explicit libc/ABI field must exact-match the detected host
        # libc on Linux. This is independent of the artifact ``id`` so a
        # malformed index can never cross-select gnu vs musl builds.
        if artifact.get('targetOs') == 'linux' and artifact.get('targetLibc') != libc:
            reasons.append(f'libc={artifact.get("targetLibc")}')
            continue
        if artifact.get('id') != wanted_id:
            reasons.append(f'libc/ABI={artifact.get("id")}')
            continue
        api = artifact.get('runtimeApiVersion')
        if api != api_version:
            reasons.append(f'runtimeApiVersion={api}')
            continue
        matches.append(artifact)
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise RillMLValidationError(
            f'ambiguous runtime artifact match (n={len(matches)})')
    raise RillMLValidationError(
        f'no supported prebuilt rill-runtime for os={target_os} arch={target_arch} '
        f'libc={libc} apiVersion={api_version}; rejected candidates: {reasons[:8]}')


def select_named_artifact(payload, *, kind, artifact_id, version=None):
    """Select exactly one artifact by kind + stable id (model/handler)."""
    matches = [a for a in payload.get('artifacts', [])
               if a.get('kind') == kind and a.get('id') == artifact_id
               and (version is None or a.get('version') == version)]
    if len(matches) != 1:
        raise RillMLValidationError(
            f'expected exactly one {kind} artifact id={artifact_id!r}; found '
            f'{len(matches)}')
    return matches[0]


def select_compatible_model_and_handler(payload, runtime_artifact):
    """Select the named model/handler compatible with one runtime payload."""
    runtime_api = runtime_artifact.get('runtimeApiVersion')
    runtime_version = runtime_artifact.get('version')
    model = select_named_artifact(
        payload, kind='model', artifact_id=MODEL_ARTIFACT_ID)
    if model.get('runtimeApiVersion') != runtime_api:
        raise RillMLValidationError(
            'model runtimeApiVersion is incompatible with selected runtime')
    handler = select_named_artifact(
        payload, kind='handler', artifact_id=HANDLER_ARTIFACT_ID)
    if handler.get('runtimeApiVersion') != runtime_api:
        raise RillMLValidationError(
            'handler runtimeApiVersion is incompatible with selected runtime')
    if handler.get('handlerApiVersion') != 1:
        raise RillMLValidationError('handler handlerApiVersion must be 1')
    if _semver_key(handler['minRuntimeVersion']) > _semver_key(runtime_version):
        raise RillMLValidationError(
            'handler minRuntimeVersion exceeds selected runtime version')
    return model, handler


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def verify_artifact_file(artifact, path):
    """Re-verify a downloaded artifact against the index (size + SHA-256)."""
    expected_size = artifact['size']
    expected_sha = artifact['sha256']
    path = Path(path)
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise RillMLValidationError(f'{path.name}: artifact is not a regular file')
    actual_size = st.st_size
    if actual_size != expected_size:
        raise RillMLValidationError(
            f'{path.name}: size mismatch (expected {expected_size}, got {actual_size})')
    actual_sha = sha256_file(path)
    if actual_sha.lower() != expected_sha.lower():
        raise RillMLValidationError(
            f'{path.name}: SHA-256 mismatch (expected {expected_sha}, got {actual_sha})')
    return actual_sha


class _HTTPSOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _http_get(url, *, timeout, attempts, max_bytes, sink=None):
    _validate_https_url(url)
    deadline = time.monotonic() + max(float(timeout), 0.0)
    for attempt in range(1, attempts + 1):
        try:
            if sink is not None:
                sink.seek(0)
                sink.truncate(0)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('overall download deadline expired')
            request = urllib.request.Request(
                url, headers={'User-Agent': 'rill-xray-agent/1.0'})
            opener = urllib.request.build_opener(_HTTPSOnlyRedirectHandler)
            with opener.open(request, timeout=min(timeout, remaining)) as response:
                _validate_https_url(response.geturl())
                length = response.headers.get('Content-Length')
                if length is not None:
                    try:
                        if int(length) > max_bytes:
                            raise RillMLDownloadError(
                                f'response too large ({length} > {max_bytes} bytes)')
                    except ValueError:
                        pass
                chunks = []
                digest = hashlib.sha256()
                total = 0
                reader = getattr(response, 'read1', response.read)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError('overall download deadline expired')
                    try:
                        response.fp.raw._sock.settimeout(min(timeout, remaining))
                    except (AttributeError, OSError):
                        pass
                    block = reader(min(64 * 1024, max_bytes + 1 - total))
                    if not block:
                        break
                    total += len(block)
                    digest.update(block)
                    if sink is None:
                        chunks.append(block)
                    else:
                        view = memoryview(block)
                        offset = 0
                        while offset < len(view):
                            written = sink.write(view[offset:])
                            if written is None or written <= 0:
                                raise RillMLDownloadError('artifact staging write made no progress')
                            offset += written
                    if total > max_bytes:
                        raise RillMLDownloadError(f'response too large (>{max_bytes} bytes)')
                if sink is None:
                    return b''.join(chunks)
                return {'size': total, 'sha256': digest.hexdigest()}
        except (urllib.error.URLError, TimeoutError, RillMLDownloadError) as exc:
            if isinstance(exc, RillMLDownloadError) and 'too large' in str(exc):
                raise
            if (isinstance(exc, urllib.error.HTTPError)
                    and exc.code not in {408, 425, 429, 500, 502, 503, 504}):
                raise RillMLDownloadError(
                    f'non-retryable HTTP status {exc.code} for {url!r}') from exc
            if attempt == attempts:
                raise RillMLDownloadError(f'fetch failed for {url!r}: {exc}') from exc
            time.sleep(min(2 ** (attempt - 1), 8, max(0, deadline - time.monotonic())))
    raise RillMLDownloadError(f'fetch failed for {url!r}')


def fetch_release_index(index_url=None, *, timeout=60.0, attempts=4):
    """Fetch the (signed) release index bytes over HTTPS."""
    url = index_url or os.environ.get(
        'RILLML_INDEX_URL', STABLE_INDEX_URL)
    return _http_get(url, timeout=timeout, attempts=attempts,
                     max_bytes=MAX_INDEX_BYTES)


def download_artifact(artifact, dest_dir, *, timeout=60.0, attempts=4):
    """Download + re-verify an artifact; returns the local Path (executable)."""
    url = artifact['url']
    _validate_https_url(url)
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    reject_ancestor_symlinks(dest)
    name = urllib.parse.urlparse(url).path.rstrip('/').rsplit('/', 1)[-1]
    if not name or name in ('.', '..'):
        raise RillMLValidationError(f'artifact URL has no usable filename: {url!r}')
    target = dest / name
    if target.is_symlink():
        raise RillMLValidationError(f'staging path is a symlink: {target}')
    size = artifact.get('size')
    if not isinstance(size, int) or isinstance(size, bool) or not 0 < size <= MAX_ARTIFACT_BYTES:
        raise RillMLValidationError('artifact size outside accepted bounds')
    fd, temp_name = tempfile.mkstemp(prefix=f'.{name}.download.', dir=dest)
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, 'wb') as output:
            result = _http_get(url, timeout=timeout, attempts=attempts,
                               max_bytes=min(MAX_ARTIFACT_BYTES, size), sink=output)
            if isinstance(result, bytes):
                output.write(result)
                result = {'size': len(result), 'sha256': hashlib.sha256(result).hexdigest()}
            output.flush()
            os.fsync(output.fileno())
        if result.get('size') != size or result.get('sha256') != artifact.get('sha256'):
            raise RillMLValidationError(f'{name}: size or SHA-256 mismatch')
        os.chmod(temp, 0o750)
        os.replace(temp, target)
        dir_fd = os.open(dest, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        verify_artifact_file(artifact, target)
    except Exception:
        temp.unlink(missing_ok=True)
        raise
    return target


def _ipc_call(process, request, *, timeout=None, deadline=None):
    """Send one NDJSON request and read a bounded line by an absolute deadline."""
    if deadline is None:
        deadline = time.monotonic() + timeout
    if process.stdin is None or process.stdout is None:
        raise RillMLProbeError('runtime IPC streams unavailable')
    selector = selectors.DefaultSelector()
    out_fd, in_fd = process.stdout.fileno(), process.stdin.fileno()
    err_fd = process.stderr.fileno() if process.stderr is not None else None
    os.set_blocking(out_fd, False)
    os.set_blocking(in_fd, False)
    if err_fd is not None:
        os.set_blocking(err_fd, False)
    pending = memoryview((json.dumps(request, separators=(',', ':')) + '\n').encode())
    raw = bytearray(getattr(process, '_rillml_ipc_buffer', b''))
    process._rillml_ipc_buffer = b''
    stderr = bytearray()
    selector.register(process.stdin, selectors.EVENT_WRITE, 'stdin')
    selector.register(process.stdout, selectors.EVENT_READ, 'stdout')
    if err_fd is not None:
        selector.register(process.stderr, selectors.EVENT_READ, 'stderr')
    try:
        while True:
            if len(raw) > MAX_IPC_LINE_BYTES:
                raise RillMLProbeError('runtime response exceeds IPC line bound')
            newline = raw.find(b'\n')
            if newline >= 0:
                response = bytes(raw[:newline + 1])
                process._rillml_ipc_buffer = bytes(raw[newline + 1:])
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RillMLProbeError('runtime IPC deadline expired')
            for key, _ in selector.select(remaining):
                if key.data == 'stdin':
                    if not pending:
                        selector.unregister(process.stdin)
                        continue
                    try:
                        count = os.write(in_fd, pending[:65536])
                        if count <= 0:
                            raise RillMLProbeError('runtime IPC write made no progress')
                        pending = pending[count:]
                    except BlockingIOError:
                        pass
                    except BrokenPipeError as exc:
                        raise RillMLProbeError('runtime closed IPC input') from exc
                elif key.data == 'stdout':
                    try:
                        chunk = os.read(out_fd, min(65536, MAX_IPC_LINE_BYTES + 1 - len(raw)))
                    except BlockingIOError:
                        continue
                    if not chunk:
                        raise RillMLProbeError(
                            f'runtime closed stdout after {request.get("method")!r}; '
                            f'stderr={bytes(stderr[:512]).decode("utf-8", errors="replace")!r}')
                    raw.extend(chunk)
                else:
                    try:
                        chunk = os.read(err_fd, 4096)
                    except BlockingIOError:
                        continue
                    if chunk and len(stderr) < 512:
                        stderr.extend(chunk[:512 - len(stderr)])
            if err_fd is not None:
                try:
                    while True:
                        chunk = os.read(err_fd, 4096)
                        if not chunk:
                            break
                        if len(stderr) < 512:
                            stderr.extend(chunk[:512 - len(stderr)])
                except BlockingIOError:
                    pass
    finally:
        selector.close()
    try:
        result = json.loads(response.decode('utf-8'))
        if not isinstance(result, dict):
            raise RillMLProbeError('runtime IPC response must be a JSON object')
        return result
    except RillMLProbeError:
        raise
    except ValueError as exc:
        raise RillMLProbeError(f'runtime returned invalid JSON: {exc}') from exc


def _bounded_process_output(process, *, deadline, max_bytes=1024 * 1024):
    selector = selectors.DefaultSelector()
    output = {'stdout': bytearray(), 'stderr': bytearray()}
    try:
        for name in ('stdout', 'stderr'):
            stream = getattr(process, name)
            if stream is not None:
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, name)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RillMLProbeError('runtime --help deadline expired')
            for key, _ in selector.select(remaining):
                try:
                    chunk = os.read(key.fd, min(65536, max_bytes + 1 - len(output[key.data])))
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                output[key.data].extend(chunk)
                if len(output[key.data]) > max_bytes:
                    raise RillMLProbeError(f'runtime --help {key.data} exceeds output bound')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RillMLProbeError('runtime --help deadline expired')
        process.wait(timeout=remaining)
        return bytes(output['stdout']), bytes(output['stderr'])
    except subprocess.TimeoutExpired as exc:
        raise RillMLProbeError('runtime --help deadline expired') from exc
    finally:
        selector.close()


def _kill_probe_process(process):
    try:
        if os.name == 'posix':
            os.killpg(process.pid, signal.SIGKILL)
        elif process.poll() is None:
            process.kill()
    except ProcessLookupError:
        pass
    if process.poll() is None:
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def probe_runtime(runtime_path, *, expected_version=None,
                  expected_model_version=None, expected_handler_version=None,
                  model_path=None,
                  handler_path=None, trusted_key_id=None, public_key_hex=None,
                  timeout=30.0):
    """Startup / compatibility probe for a staged rill-runtime binary.

    ``model_path`` + ``handler_path`` select the full v2 IPC handshake + health
    check; otherwise a lightweight ``--help`` execution check is performed.
    Returns a structured result dict. Raises :class:`RillMLProbeError` on any
    incompatibility so a bad candidate never replaces the current runtime.
    """
    runtime_path = Path(runtime_path)
    if not runtime_path.is_file():
        raise RillMLProbeError(f'runtime binary missing: {runtime_path}')
    if not os.access(runtime_path, os.X_OK):
        raise RillMLProbeError(f'runtime binary is not executable: {runtime_path}')
    key_id = trusted_key_id or DEFAULT_PUBLISHER_KEY_ID
    pub_hex = public_key_hex or DEFAULT_PUBLIC_KEY_HEX
    if model_path and handler_path:
        command = [str(runtime_path), 'serve',
                   '--pack', str(model_path),
                   '--model-trust-key', f'{key_id}={pub_hex}',
                   '--handler', str(handler_path),
                   '--handler-trust-key', f'{key_id}={pub_hex}']
    else:
        command = [str(runtime_path), '--help']
    deadline = time.monotonic() + timeout
    try:
        process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, bufsize=0,
            start_new_session=(os.name == 'posix'))
    except OSError as exc:
        raise RillMLProbeError(f'failed to execute runtime: {exc}') from exc
    try:
        if model_path and handler_path:
            handshake = _ipc_call(process, {
                'method': 'handshake',
                'requestId': 'rillml-probe-handshake',
                'apiVersion': SUPPORTED_API_VERSION,
                'clientName': 'rill-xray-agent',
                'clientVersion': '1.0.0',
            }, deadline=deadline)
            capabilities = handshake.get('effectiveCapabilities')
            checks = {
                'kind': handshake.get('kind') == 'handshake',
                'requestId': handshake.get('requestId') == 'rillml-probe-handshake',
                'apiVersion': handshake.get('apiVersion') == SUPPORTED_API_VERSION,
                'runtimeVersion': (
                    expected_version is None
                    or handshake.get('runtimeVersion') == expected_version),
                'modelPackVersion': (
                    expected_model_version is None
                    or handshake.get('modelPackVersion') == expected_model_version),
                'handlerVersion': (
                    expected_handler_version is None
                    or handshake.get('handlerVersion') == expected_handler_version),
                'capabilities': isinstance(capabilities, list) and bool(capabilities),
            }
            if not all(checks.values()):
                raise RillMLProbeError(
                    f'IPC handshake incompatible: {json.dumps(handshake, sort_keys=True)}')
            health = _ipc_call(process, {
                'method': 'health', 'requestId': 'rillml-probe-health',
                'apiVersion': SUPPORTED_API_VERSION,
            }, deadline=deadline)
            if (health.get('kind') != 'health'
                    or health.get('requestId') != 'rillml-probe-health'
                    or health.get('apiVersion') != SUPPORTED_API_VERSION
                    or health.get('healthy') is not True):
                raise RillMLProbeError(
                    f'runtime health probe failed: {json.dumps(health, sort_keys=True)}')
            return {
                'probe': 'handshake',
                'executes': True,
                'runtimeVersion': handshake.get('runtimeVersion'),
                'modelPackId': handshake.get('modelPackId'),
                'handlerId': handshake.get('handlerId'),
                'effectiveCapabilities': capabilities,
                'checks': checks,
            }
        if process.stdin is not None:
            process.stdin.close()
        out, err = _bounded_process_output(process, deadline=deadline)
        if process.returncode != 0:
            raise RillMLProbeError(
                f'runtime --help exited {process.returncode}: '
                f'{err.decode("utf-8", errors="replace")[:256]!r}')
        return {'probe': 'lightweight', 'executes': True, 'exitCode': 0}
    finally:
        _kill_probe_process(process)
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


class RillMLRuntimeManager:
    """Staging / current / rollback lifecycle for the prebuilt runtime.

    Layout under ``root``:
      staging/    downloaded but not yet verified/activated assets
      current/    the active verified runtime binary (``rill-runtime``)
      rollback/   the previous-good binary preserved by the last activation
      state.json  atomic activation metadata (version, artifact, probe result)

    All mutations are atomic; a failed probe or verification never touches
    ``current``. If the platform has no supported upstream artifact the manager
    stays deterministically unavailable (never compiles, never guesses).
    """

    def __init__(self, root, *, index_url=None, public_key_hex=None,
                 trusted_key_id=None, channel='stable', api_version=SUPPORTED_API_VERSION,
                 expected_release_version=None):
        self.root = Path(root)
        self.index_url = index_url or os.environ.get(
            'RILLML_INDEX_URL', STABLE_INDEX_URL)
        if trusted_key_id is None and public_key_hex is None:
            self.public_key_hex = None
            self.trusted_key_id = None
        else:
            self.public_key_hex = public_key_hex or DEFAULT_PUBLIC_KEY_HEX
            self.trusted_key_id = trusted_key_id or DEFAULT_PUBLISHER_KEY_ID
        self.channel = channel
        self.api_version = api_version
        self.expected_release_version = expected_release_version
        if self.expected_release_version is not None:
            _semver_key(self.expected_release_version)
        self.staging_dir = self.root / 'staging'
        self.current_dir = self.root / 'current'
        self.rollback_dir = self.root / 'rollback'
        self.state_path = self.root / 'state.json'
        self.lock_path = self.root / '.lifecycle.lock'

    @contextlib.contextmanager
    def _lifecycle_lock(self, *, shared=False):
        key = str(self.root.absolute())
        with _LOCKS_GUARD:
            thread_lock = _LOCKS.setdefault(key, threading.RLock())
        thread_lock.acquire()
        active = getattr(_LOCK_LOCAL, 'active', set())
        nested = key in active
        fd = None
        try:
            if shared and (not self.root.exists() or not self.lock_path.exists()):
                yield
                return
            reject_ancestor_symlinks(self.root)
            if not shared:
                self.root.mkdir(parents=True, exist_ok=True)
            if not nested:
                fd = os.open(self.lock_path, os.O_RDONLY if shared else (os.O_CREAT | os.O_RDWR), 0o600)
                fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
                _LOCK_LOCAL.active = active | {key}
            yield
        finally:
            if fd is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
                _LOCK_LOCAL.active = active
            thread_lock.release()

    def _verified_file(self, path, record):
        if not isinstance(record, dict) or path.is_symlink() or self.root.is_symlink():
            return False
        try:
            reject_ancestor_symlinks(path.parent)
            st = path.lstat()
            if (not stat.S_ISREG(st.st_mode) or not st.st_mode & 0o111
                    or st.st_mode & 0o022 or st.st_size != record.get('size')):
                return False
            digest = record.get('sha256')
            return isinstance(digest, str) and SHA256_RE.fullmatch(digest) and sha256_file(path) == digest
        except (OSError, UnsafePathError):
            return False

    def _read_state(self):
        try:
            reject_ancestor_symlinks(self.root)
            if self.state_path.is_symlink():
                return {}
            if self.state_path.exists():
                st = self.state_path.lstat()
                if (not stat.S_ISREG(st.st_mode) or st.st_mode & 0o022
                        or (os.geteuid() == 0 and st.st_uid != 0)):
                    return {}
            state = read_json(self.state_path)
            return state if isinstance(state, dict) else {}
        except Exception:
            return {}

    def _write_state(self, state):
        atomic_write_bytes(self.state_path, canonical_bytes(state) + b'\n', 0o600)

    def _fsync_dir(self, path):
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
        try: os.fsync(fd)
        finally: os.close(fd)

    def _restore_transaction(self, directory):
        journal_path = directory / 'journal.json'
        if journal_path.is_symlink() or not journal_path.is_file():
            raise RillMLValidationError('unsafe lifecycle journal')
        journal = read_json(journal_path)
        if journal.get('status') == 'committed':
            shutil.rmtree(directory)
            return
        for name, destination in (('current', self._current_binary()),
                                  ('rollback', self.rollback_dir / 'rill-runtime')):
            backup = directory / name
            if journal.get(name):
                if backup.is_symlink() or not backup.is_file():
                    raise RillMLValidationError(f'unsafe transaction snapshot: {backup}')
                destination.parent.mkdir(parents=True, exist_ok=True)
                temp = destination.with_name(f'.{destination.name}.restore.{secrets.token_hex(8)}')
                shutil.copy2(backup, temp)
                with temp.open('rb') as stream: os.fsync(stream.fileno())
                os.replace(temp, destination)
            else:
                destination.unlink(missing_ok=True)
        state_backup = directory / 'state'
        if journal.get('state'):
            if state_backup.is_symlink() or not state_backup.is_file():
                raise RillMLValidationError('unsafe transaction state snapshot')
            atomic_write_bytes(self.state_path, state_backup.read_bytes(), 0o600)
        else:
            self.state_path.unlink(missing_ok=True)
        for path in (self.current_dir, self.rollback_dir, self.root):
            if path.is_dir(): self._fsync_dir(path)
        shutil.rmtree(directory)
        self._fsync_dir(self.root)

    def _recover_transactions(self):
        for directory in sorted(self.root.glob('.txn-*')):
            if directory.is_symlink() or not directory.is_dir():
                raise RillMLValidationError('unsafe lifecycle transaction entry')
            if not (directory / 'journal.json').exists():
                shutil.rmtree(directory)
                continue
            try: self._restore_transaction(directory)
            except Exception as exc:
                raise RillMLValidationError(f'Runtime recovery required at {directory}: {exc}') from exc

    @contextlib.contextmanager
    def _state_transaction(self):
        directory = Path(tempfile.mkdtemp(prefix='.txn-', dir=self.root))
        snapshots = {'current': self._current_binary(),
                     'rollback': self.rollback_dir / 'rill-runtime', 'state': self.state_path}
        journal = {'status': 'prepared'}
        try:
            for name, source in snapshots.items():
                if source.is_symlink(): raise RillMLValidationError(f'unsafe transaction source: {source}')
                journal[name] = source.is_file()
                if journal[name]:
                    shutil.copy2(source, directory / name)
                    with (directory / name).open('rb') as stream: os.fsync(stream.fileno())
            atomic_write_bytes(directory / 'journal.json', canonical_bytes(journal) + b'\n', 0o600)
            self._fsync_dir(directory); self._fsync_dir(self.root)
            yield
            for path in (self.current_dir, self.rollback_dir, self.root):
                if path.is_dir(): self._fsync_dir(path)
            journal['status'] = 'committed'
            atomic_write_bytes(directory / 'journal.json', canonical_bytes(journal) + b'\n', 0o600)
            self._fsync_dir(self.root)
            shutil.rmtree(directory); self._fsync_dir(self.root)
        except Exception:
            try:
                if (directory / 'journal.json').is_file(): self._restore_transaction(directory)
                else: shutil.rmtree(directory, ignore_errors=True)
            except Exception:
                pass
            raise

    def _current_binary(self):
        return self.current_dir / 'rill-runtime'

    def _ensure_runtime_group_readable(self):
        """Best-effort group-read access so the unprivileged Runtime (§P0-16)
        can reflect the verified runtime over IPC.

        Root keeps write ownership; group members (``rill-xray-agent``) get
        read/traverse on the tree. Directories get setgid so files created by
        later root lifecycle ops inherit the group. Non-root callers (test
        sandboxes) cannot chown; chmod is still applied.
        """
        if not self.root.exists():
            return
        targets = (
            (self.root, _RILLML_ROOT_MODE),
            (self.current_dir, _RILLML_ROOT_MODE),
            (self.rollback_dir, _RILLML_ROOT_MODE),
            (self.staging_dir, _RILLML_ROOT_MODE),
            # Runtime reads this lock to take a shared, read-only status lock.
            (self.lock_path, _RILLML_STATE_MODE),
            (self.state_path, _RILLML_STATE_MODE),
            (self.current_dir / 'rill-runtime', _RILLML_BIN_MODE),
            (self.rollback_dir / 'rill-runtime', _RILLML_BIN_MODE),
        )
        for path, mode in targets:
            try:
                os.chmod(path, mode)
            except OSError:
                pass
        if os.geteuid() == 0:
            try:
                gid = grp.getgrnam(RILL_GROUP).gr_gid
            except KeyError:
                return
            for path, _mode in targets:
                try:
                    os.chown(path, 0, gid)
                except OSError:
                    pass

    def status(self):
        """Local state + platform identity. Never touches the network."""
        try:
            platform_ = detect_platform()
        except RillMLUnsupported as exc:
            return {
                'schemaVersion': 1, 'supported': False, 'platform': None,
                'channel': self.channel,
                'requiredApiVersion': self.api_version,
                'available': False,
                'unavailableReason': str(exc),
                'current': None, 'rollback': None,
            }
        with self._lifecycle_lock(shared=True):
            state = self._read_state()
            pending = any(self.root.glob('.txn-*'))
            current_bin = self._current_binary()
            current = None
            if (not pending and state.get('version')
                    and self._verified_file(current_bin, state.get('currentRecord'))):
                current = {'version': state.get('version'), 'artifactId': state.get('artifactId'),
                           'path': str(current_bin),
                           'activatedAtEpochSeconds': state.get('activatedAtEpochSeconds'),
                           'probe': state.get('probe')}
            rollback_bin = self.rollback_dir / 'rill-runtime'
            rollback = None
            if (not pending and state.get('rollbackVersion')
                    and self._verified_file(rollback_bin, state.get('rollbackRecord'))):
                rollback = {'version': state.get('rollbackVersion'),
                            'artifactId': state.get('rollbackArtifactId'),
                            'path': str(rollback_bin)}
        return {
            'schemaVersion': 1, 'supported': True, 'platform': platform_,
            'channel': self.channel, 'requiredApiVersion': self.api_version,
            'available': current is not None,
            'unavailableReason': ('recovery-required' if pending else
                                  ('unverified-current' if state.get('version') and current is None else None)),
            'current': current, 'rollback': rollback,
        }

    def resolve(self, *, timeout=60.0, attempts=4):
        """Read + verify the signed index and select this host's artifact.

        Read-only: downloads nothing, mutates nothing. Returns the selected
        artifact plus the verified index metadata.
        """
        platform_ = detect_platform()
        text = fetch_release_index(self.index_url, timeout=timeout, attempts=attempts)
        payload = parse_release_index(
            text.decode('utf-8'), trusted_key_id=self.trusted_key_id,
            public_key_hex=self.public_key_hex, channel=self.channel)
        artifact = select_runtime_artifact(
            payload, target_os=platform_['os'], target_arch=platform_['arch'],
            libc=platform_['libc'], api_version=self.api_version,
            channel=self.channel)
        expected = self.expected_release_version
        if expected is not None and artifact['version'] != expected:
            raise RillMLValidationError(
                f'selected stable release {artifact["version"]} != '
                f'audited expected release {expected}')
        return {
            'platform': platform_,
            'indexUrl': self.index_url,
            'channel': payload.get('channel'),
            'publisherKeyId': payload.get('publisherKeyId'),
            'version': artifact['version'],
            'artifact': artifact,
            'payload': payload,
            'expectedReleaseVersion': expected,
            'selectedReleaseVersion': artifact['version'],
        }

    def install(self, *, probe='lightweight', timeout=60.0, attempts=4,
                allow_downgrade=False):
        with self._lifecycle_lock():
            self._recover_transactions()
            return self._install_locked(probe=probe, timeout=timeout,
                                        attempts=attempts,
                                        allow_downgrade=allow_downgrade)

    def _install_locked(self, *, probe='lightweight', timeout=60.0, attempts=4,
                allow_downgrade=False):
        """Stage, verify, probe and atomically activate the current runtime.

        ``probe='handshake'`` additionally fetches the matching model + handler
        packs from the same signed index and performs a full v2 IPC handshake +
        health check before activation. On any failure the previous-good
        ``current`` (if any) is preserved untouched. By default the stable
        index may never downgrade an installed verified runtime; only an
        explicit ``allow_downgrade=True`` (operator action) overrides that.
        """
        resolved = self.resolve(timeout=timeout, attempts=attempts)
        artifact = resolved['artifact']
        payload = resolved['payload']
        current_version = (self._read_state().get('version')
                           if self.status().get('available') else None)
        if current_version and not allow_downgrade:
            if _semver_key(artifact['version']) < _semver_key(current_version):
                raise RillMLUnsupported(
                    f'stable index runtime {artifact["version"]} < installed '
                    f'{current_version}; refusing downgrade (explicit '
                    f'allow_downgrade=True required)')
        staged = download_artifact(artifact, self.staging_dir,
                                   timeout=timeout, attempts=attempts)
        model = handler = None
        model_path = handler_path = None
        if probe == 'handshake':
            model, handler = select_compatible_model_and_handler(
                payload, artifact)
            model_path = download_artifact(model, self.staging_dir,
                                           timeout=timeout, attempts=attempts)
            handler_path = download_artifact(handler, self.staging_dir,
                                             timeout=timeout, attempts=attempts)
        trust_key_id = self.trusted_key_id or payload.get('publisherKeyId')
        trust_pub_hex = self.public_key_hex or DEFAULT_PUBLISHER_KEYS.get(trust_key_id)
        if trust_pub_hex is None:
            raise RillMLValidationError(
                f'release index publisherKeyId {trust_key_id!r} is not trusted')
        probe_result = probe_runtime(
            staged, expected_version=artifact['version'],
            expected_model_version=(model or {}).get('version'),
            expected_handler_version=(handler or {}).get('version'),
            model_path=model_path, handler_path=handler_path,
            trusted_key_id=trust_key_id,
            public_key_hex=trust_pub_hex)
        self._activate(artifact, staged, probe_result, resolved=resolved)
        return {'activated': True, 'status': self.status(), 'probe': probe_result}

    def _activate(self, artifact, staged, probe_result, *, resolved=None):
        with self._state_transaction():
            return self._activate_untransactional(artifact, staged, probe_result,
                                                  resolved=resolved)

    def _activate_untransactional(self, artifact, staged, probe_result, *, resolved=None):
        self.root.mkdir(parents=True, exist_ok=True)
        current_bin = self._current_binary()
        rollback_bin = self.rollback_dir / 'rill-runtime'
        # Never follow or create symlinks in the managed tree.
        for path in (self.current_dir, self.rollback_dir):
            if path.is_symlink():
                raise RillMLValidationError(f'managed path is a symlink: {path}')
        # Preserve the current binary as the rollback (previous-good).
        prior_state = self._read_state()
        prior_record = prior_state.get('currentRecord')
        previous_good = self._verified_file(current_bin, prior_record)
        if previous_good:
            self.rollback_dir.mkdir(parents=True, exist_ok=True)
            if rollback_bin.exists() or rollback_bin.is_symlink():
                rollback_bin.unlink()
            os.replace(current_bin, rollback_bin)
        # Move the staged verified binary into place atomically.
        self.current_dir.mkdir(parents=True, exist_ok=True)
        os.replace(staged, current_bin)
        state = prior_state
        current_record = {
            'sha256': artifact['sha256'], 'size': artifact['size'],
            'indexSha256': hashlib.sha256(canonical_bytes((resolved or {}).get('payload', {}))).hexdigest(),
            'publisherKeyId': (resolved or {}).get('publisherKeyId'),
            'version': artifact['version'],
            'platform': (resolved or {}).get('platform'),
            'runtimeApiVersion': artifact.get('runtimeApiVersion'),
            'artifactId': artifact.get('id'), 'probe': probe_result,
        }
        state.update({
            'version': artifact['version'],
            'artifactId': artifact.get('id'),
            'targetOs': artifact.get('targetOs'),
            'targetArch': artifact.get('targetArch'),
            'targetLibc': artifact.get('targetLibc'),
            'runtimeApiVersion': artifact.get('runtimeApiVersion'),
            'source': 'rill-ml-stable-index',
            'activatedAtEpochSeconds': int(time.time()),
            'probe': probe_result,
            'rollbackVersion': (state.get('version') if previous_good else state.get('rollbackVersion')),
            'rollbackArtifactId': (state.get('artifactId') if previous_good else state.get('rollbackArtifactId')),
            'rollbackRecord': (prior_record if previous_good else state.get('rollbackRecord')),
            'currentRecord': current_record,
        })
        self._write_state(state)
        # The unprivileged Runtime (§P0-16) must be able to reflect the newly
        # activated runtime over the read-only IPC surface. Activation owns the
        # tree, so re-assert the group-readable modes here (same as rollback).
        self._ensure_runtime_group_readable()

    def rollback(self):
        with self._lifecycle_lock():
            self._recover_transactions()
            return self._rollback_locked()

    def _rollback_locked(self):
        """Restore the previous-good runtime into ``current`` (if present)."""
        rollback_bin = self.rollback_dir / 'rill-runtime'
        state = self._read_state()
        if not self._verified_file(rollback_bin, state.get('rollbackRecord')):
            raise RillMLUnsupported('no previous-good runtime available to restore')
        current_bin = self._current_binary()
        with self._state_transaction():
            if current_bin.is_file() and not current_bin.is_symlink(): current_bin.unlink()
            self.current_dir.mkdir(parents=True, exist_ok=True)
            os.replace(rollback_bin, current_bin)
            state.update({
                'rollbackVersion': state.get('version'),
                'rollbackArtifactId': state.get('artifactId'),
                'rollbackRecord': state.get('currentRecord'),
                'version': state.get('rollbackVersion'),
                'artifactId': state.get('rollbackArtifactId'),
                'currentRecord': state.get('rollbackRecord'),
            })
            self._write_state(state)
            self._ensure_runtime_group_readable()
        return {'rolledBack': True, 'status': self.status()}

    def upgrade(self, *, probe='lightweight', timeout=60.0, attempts=4,
                allow_downgrade=False):
        with self._lifecycle_lock():
            self._recover_transactions()
            return self._upgrade_locked(probe=probe, timeout=timeout,
                                        attempts=attempts,
                                        allow_downgrade=allow_downgrade)

    def _upgrade_locked(self, *, probe='lightweight', timeout=60.0, attempts=4,
                allow_downgrade=False):
        """Refresh against the stable index and install a newer compatible
        runtime. If the resolved stable runtime equals or predates the verified
        installed one the current runtime is kept (no downgrade, no churn)."""
        artifact = self.resolve(timeout=timeout, attempts=attempts)['artifact']
        current_version = (self._read_state().get('version')
                           if self.status().get('available') else None)
        if current_version:
            if _semver_key(artifact['version']) < _semver_key(current_version):
                if not allow_downgrade:
                    raise RillMLUnsupported(
                        f'stable index runtime {artifact["version"]} < installed '
                        f'{current_version}; refusing downgrade')
                return self.install(probe=probe, timeout=timeout, attempts=attempts,
                                    allow_downgrade=True)
            if _semver_key(artifact['version']) == _semver_key(current_version):
                return {'upgraded': False, 'reason': 'already-current',
                        'status': self.status()}
        return self.install(probe=probe, timeout=timeout, attempts=attempts,
                            allow_downgrade=allow_downgrade)

    def reinstall(self, *, probe='lightweight', timeout=60.0, attempts=4):
        """Reuse a verified current runtime when one is present; otherwise run a
        fresh verified install. Never recompiles and never wipes previous-good."""
        with self._lifecycle_lock():
            self._recover_transactions()
            if self.status().get('available'):
                return {'reused': True, 'status': self.status()}
            return self._install_locked(probe=probe, timeout=timeout, attempts=attempts)

    def native_status(self):
        """Spec §34 status surface: ``nativeRuntime`` + ``fallback``.

        Read-only and offline (never touches the network): reflects the verified
        installed runtime and host platform identity.
        """
        with self._lifecycle_lock(shared=True):
            status = self.status()
            state = self._read_state()
        platform_ = status.get('platform') or {}
        current = status.get('current')
        if status.get('supported') and status.get('available') and current:
            native = {
                'status': 'active',
                'version': current.get('version'),
                'targetOs': state.get('targetOs') or platform_.get('os'),
                'targetArch': state.get('targetArch') or platform_.get('arch'),
                'targetLibc': state.get('targetLibc') or platform_.get('libc'),
                'runtimeApiVersion': state.get('runtimeApiVersion')
                or self.api_version,
                'source': 'rill-ml-stable-index',
                'verified': True,
            }
        else:
            native = {
                'status': 'unavailable',
                'version': None,
                'targetOs': platform_.get('os'),
                'targetArch': platform_.get('arch'),
                'targetLibc': platform_.get('libc'),
                'runtimeApiVersion': self.api_version,
                'source': 'rill-ml-stable-index',
                'verified': False,
                'unavailableReason': status.get('unavailableReason'),
            }
        return {'schemaVersion': 1, 'nativeRuntime': native,
                'fallback': 'portable-python'}
