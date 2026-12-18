#!/usr/bin/env python3
"""Strict verification and staging of a native (Zig) payload directory.

The canonical bundle ships this module in ``scripts/`` so the installer and the
build-time canonical-manifest builder validate a native payload with the EXACT
same rules. Nothing here trusts a self-reported field on its own: the manifest
is checked against an exact schema/entrypoint allowlist, every byte is hashed
from the same descriptor that is copied, and the ELF header is parsed to prove
class, endianness, machine, ARM hard-float ABI and static linkage.

CLI:
  native_payload_check.py --root DIR --triple TRIPLE --check
  native_payload_check.py --root DIR --triple TRIPLE --dest DIR --record FILE
                           [--expect-commit SHA] [--expect-source-sha SHA]

Exit codes: 0 = payload verified (and staged), 2 = payload rejected.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import struct
import sys

# Build-time independent reference validator. Installation uses the native
# payload verifier with the same exact production allowlist.
PRODUCTION_ENTRYPOINTS = (
    "rill-xray-agent",
    "rill-xray-agent-agent",
    "rill-xray-agent-apply",
    "rill-xray-agent-auto-evaluate",
    "rill-xray-agent-install",
    "rill-xray-agent-manage",
    "rill-xray-agent-observer",
    "rill-xray-agent-rillml",
    "rill-xray-agent-root-policy",
    "rill-xray-agent-runtime",
)
REQUIRED_ENTRYPOINTS = PRODUCTION_ENTRYPOINTS

# triple -> (ELF class, ELF machine)
ELF_TARGETS = {
    "x86_64-linux-musl": (2, 62),
    "aarch64-linux-musl": (2, 183),
    "arm-linux-musleabihf": (1, 40),
}

MANIFEST_KEYS = {
    "schemaVersion",
    "target",
    "cpu",
    "zigVersion",
    "optimize",
    "linkage",
    "buildCommit",
    "sourceSha256",
    "files",
}
ENTRY_KEYS = {"name", "bytes", "sha256"}
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_BINARY_BYTES = 32 * 1024 * 1024
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
ET_EXEC = 2
ET_DYN = 3
EF_ARM_ABI_FLOAT_HARD = 0x400


class PayloadError(Exception):
    """A payload that must never be installed."""


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _hex64(value) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(c in "0123456789abcdef" for c in value)


def _commit40(value) -> bool:
    if not isinstance(value, str) or len(value) != 40:
        return False
    return all(c in "0123456789abcdef" for c in value)


def _read_regular(path: str, limit: int) -> bytes:
    """Read a regular, non-symlinked file through one descriptor."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise PayloadError(f"{path}: 无法安全打开（{exc.strerror}）") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PayloadError(f"{path}: 不是普通文件")
        if st.st_size > limit:
            raise PayloadError(f"{path}: 文件大小 {st.st_size} 超过上限 {limit}")
        chunks = []
        remaining = limit + 1
        while remaining > 0:
            block = os.read(fd, min(remaining, 1 << 20))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        data = b"".join(chunks)
        if len(data) > limit:
            raise PayloadError(f"{path}: 文件内容超过上限 {limit}")
        return data
    finally:
        os.close(fd)


def elf_identity(raw: bytes, triple: str, name: str) -> None:
    """Prove the real ELF identity, not the manifest's self-report."""
    want_class, want_machine = ELF_TARGETS[triple]
    if len(raw) < 52:
        raise PayloadError(f"{name}: 文件过小，不是有效 ELF")
    if raw[:4] != b"\x7fELF":
        raise PayloadError(f"{name}: 缺少 ELF magic")
    if raw[4] != want_class:
        raise PayloadError(f"{name}: ELF class {raw[4]} != {want_class}")
    if raw[5] != 1:
        raise PayloadError(f"{name}: 必须是小端 ELF（data={raw[5]}），不是 {triple} 契约")
    if raw[6] != 1:
        raise PayloadError(f"{name}: ELF ident version 非法")
    e_type, e_machine, e_version = struct.unpack_from("<HHI", raw, 16)
    if e_machine != want_machine:
        raise PayloadError(f"{name}: ELF machine {e_machine} != {want_machine}（{triple}）")
    if e_type not in (ET_EXEC, ET_DYN):
        raise PayloadError(f"{name}: ELF type {e_type} 不是可执行类型")
    if e_version != 1:
        raise PayloadError(f"{name}: ELF version 非法")
    if want_class == 2:
        e_phoff = struct.unpack_from("<Q", raw, 32)[0]
        e_flags = struct.unpack_from("<I", raw, 48)[0]
        e_ehsize, e_phentsize, e_phnum = struct.unpack_from("<HHH", raw, 52)
        want_ehsize, want_phentsize = 64, 56
    else:
        e_phoff = struct.unpack_from("<I", raw, 28)[0]
        e_flags = struct.unpack_from("<I", raw, 36)[0]
        e_ehsize, e_phentsize, e_phnum = struct.unpack_from("<HHH", raw, 40)
        want_ehsize, want_phentsize = 52, 32
    if e_ehsize != want_ehsize:
        raise PayloadError(f"{name}: ELF header 大小 {e_ehsize} != {want_ehsize}")
    if want_machine == 40 and not e_flags & EF_ARM_ABI_FLOAT_HARD:
        raise PayloadError(f"{name}: ARM 产物不是 hard-float ABI（flags={e_flags:#x}）")
    if e_phnum == 0 or e_phentsize != want_phentsize:
        raise PayloadError(f"{name}: program header 表非法（num={e_phnum} size={e_phentsize}）")
    if e_phoff < (52 if want_class == 1 else 64):
        raise PayloadError(f"{name}: program header 偏移落在 ELF header 内")
    if e_phoff + e_phnum * e_phentsize > len(raw):
        raise PayloadError(f"{name}: program header 表越界（文件被截断）")
    loads = 0
    for index in range(e_phnum):
        p_type = struct.unpack_from("<I", raw, e_phoff + index * e_phentsize)[0]
        if p_type == PT_INTERP:
            raise PayloadError(f"{name}: 含 PT_INTERP，不是静态链接产物")
        if p_type == PT_DYNAMIC:
            raise PayloadError(f"{name}: 含 PT_DYNAMIC，动态链接产物不允许作为原生载荷")
        if p_type == PT_LOAD:
            loads += 1
    if loads == 0:
        raise PayloadError(f"{name}: 没有 PT_LOAD 段，不是可执行 ELF")


def load_manifest(root: str) -> dict:
    try:
        st = os.lstat(root)
    except OSError as exc:
        raise PayloadError(f"{root}: 原生载荷目录不可访问（{exc.strerror}）") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise PayloadError(f"{root}: 原生载荷根不是目录（拒绝符号链接/普通文件）")
    path = os.path.join(root, "manifest.json")
    try:
        manifest = json.loads(_read_regular(path, MAX_MANIFEST_BYTES).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise PayloadError(f"{path}: manifest 不是合法 JSON（{exc}）") from exc
    if not isinstance(manifest, dict):
        raise PayloadError(f"{path}: manifest 顶层必须是对象")
    return manifest


def validate_manifest(manifest: dict, triple: str) -> list[dict]:
    unknown = set(manifest) - MANIFEST_KEYS
    missing = MANIFEST_KEYS - set(manifest)
    if unknown:
        raise PayloadError(f"manifest 含未知字段: {sorted(unknown)}")
    if missing:
        raise PayloadError(f"manifest 缺少字段: {sorted(missing)}")
    if not _is_int(manifest["schemaVersion"]) or manifest["schemaVersion"] != 1:
        raise PayloadError("manifest schemaVersion 必须是整数 1")
    if manifest["target"] != triple:
        raise PayloadError(f"manifest target {manifest['target']!r} != {triple!r}")
    if triple not in ELF_TARGETS:
        raise PayloadError(f"不支持的架构契约: {triple}")
    cpu = manifest["cpu"]
    if not isinstance(cpu, str) or not 1 <= len(cpu) <= 64:
        raise PayloadError("manifest cpu 必须是 1..64 字符串")
    if any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+-." for c in cpu):
        raise PayloadError(f"manifest cpu 含非法字符: {cpu!r}")
    if manifest["zigVersion"] != "0.17.1":
        raise PayloadError(f"manifest 工具链 {manifest['zigVersion']!r} != '0.17.1'")
    if manifest["optimize"] != "ReleaseSafe":
        raise PayloadError("manifest optimize 必须是 ReleaseSafe")
    if manifest["linkage"] != "static":
        raise PayloadError("manifest linkage 必须是 static")
    if not _hex64(manifest["sourceSha256"]):
        raise PayloadError("manifest sourceSha256 必须是 64 位小写十六进制")
    commit = manifest["buildCommit"]
    if not isinstance(commit, str) or (commit and not _commit40(commit)):
        raise PayloadError("manifest buildCommit 必须为空或完整 40 位小写提交哈希（不接受短前缀）")
    files = manifest["files"]
    if not isinstance(files, list) or not files:
        raise PayloadError("manifest files 必须是非空列表")
    seen: set[str] = set()
    validated: list[dict] = []
    for entry in files:
        if not isinstance(entry, dict):
            raise PayloadError("manifest files 条目必须是对象")
        if set(entry) != ENTRY_KEYS:
            raise PayloadError(f"manifest files 条目字段必须恰好是 {sorted(ENTRY_KEYS)}")
        name = entry["name"]
        if not isinstance(name, str) or name not in PRODUCTION_ENTRYPOINTS:
            raise PayloadError(f"manifest 含非白名单入口: {name!r}")
        if name in seen:
            raise PayloadError(f"manifest 入口重复: {name}")
        seen.add(name)
        size = entry["bytes"]
        if not _is_int(size) or not 0 < size <= MAX_BINARY_BYTES:
            raise PayloadError(f"{name}: manifest bytes 非法: {size!r}")
        if not _hex64(entry["sha256"]):
            raise PayloadError(f"{name}: manifest sha256 必须是 64 位小写十六进制")
        validated.append(entry)
    absent = set(REQUIRED_ENTRYPOINTS) - seen
    if absent:
        raise PayloadError(f"manifest 缺少必要入口: {sorted(absent)}")
    extra = seen - set(PRODUCTION_ENTRYPOINTS)
    if extra:
        raise PayloadError(f"manifest 含非生产入口: {sorted(extra)}")
    return sorted(validated, key=lambda item: item["name"])


def stage(root: str, triple: str, dest: str | None, expect_commit: str, expect_source: str) -> dict:
    manifest = load_manifest(root)
    entries = validate_manifest(manifest, triple)
    if expect_commit:
        if not _commit40(expect_commit):
            raise PayloadError("期望构建提交必须是完整 40 位哈希")
        if manifest["buildCommit"] != expect_commit:
            raise PayloadError(
                f"manifest buildCommit {manifest['buildCommit']!r} 与期望 {expect_commit!r} 不完全一致"
            )
    if expect_source and manifest["sourceSha256"] != expect_source:
        raise PayloadError("manifest sourceSha256 与期望的源码闭包摘要不一致")
    bin_dir = os.path.join(root, "bin")
    try:
        bin_st = os.lstat(bin_dir)
    except OSError as exc:
        raise PayloadError(f"{bin_dir}: bin 目录不可访问（{exc.strerror}）") from exc
    if not stat.S_ISDIR(bin_st.st_mode):
        raise PayloadError(f"{bin_dir}: bin 不是目录")
    installed = {}
    if dest is not None:
        os.makedirs(dest, mode=0o755, exist_ok=True)
        dest_st = os.lstat(dest)
        if not stat.S_ISDIR(dest_st.st_mode):
            raise PayloadError(f"{dest}: 暂存目标不是目录")
    for entry in entries:
        name = entry["name"]
        raw = _read_regular(os.path.join(bin_dir, name), MAX_BINARY_BYTES)
        if len(raw) != entry["bytes"]:
            raise PayloadError(f"{name}: 实际大小 {len(raw)} != manifest {entry['bytes']}")
        digest = hashlib.sha256(raw).hexdigest()
        if digest != entry["sha256"]:
            raise PayloadError(f"{name}: SHA-256 与 manifest 不一致")
        elf_identity(raw, triple, name)
        if dest is not None:
            target = os.path.join(dest, name)
            out = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o755)
            try:
                os.fchmod(out, 0o755)
                os.write(out, raw)
                os.fsync(out)
            finally:
                os.close(out)
        installed[name] = {"sha256": digest, "bytes": len(raw)}
    record = {
        "schemaVersion": 1,
        "implementation": "zig",
        "target": triple,
        "cpu": manifest["cpu"],
        "libc": "musl",
        "zigVersion": manifest["zigVersion"],
        "optimize": manifest["optimize"],
        "linkage": manifest["linkage"],
        "buildCommit": manifest["buildCommit"],
        "sourceSha256": manifest["sourceSha256"],
        "files": installed,
    }
    return record


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--triple", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--dest")
    parser.add_argument("--record")
    parser.add_argument("--expect-commit", default="")
    parser.add_argument("--expect-source-sha", default="")
    args = parser.parse_args()
    if args.dest and not args.record:
        parser.error("--dest 需要同时给出 --record")
    try:
        record = stage(args.root, args.triple, args.dest, args.expect_commit, args.expect_source_sha)
    except PayloadError as exc:
        print(f"原生载荷校验失败: {exc}", file=sys.stderr)
        return 2
    if args.record:
        with open(args.record, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True, indent=2) + "\n")
    print(f"native payload ok: {args.triple} ({len(record['files'])} 个入口)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
