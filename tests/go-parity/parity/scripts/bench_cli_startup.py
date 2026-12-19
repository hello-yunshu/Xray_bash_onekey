#!/usr/bin/env python3
"""Before/after CLI startup, memory and parallel-invocation benchmark.

Compares two idleleo binaries built with the same flags. The one-shot
commands never touch the real root; tempfile sandbox roots are used.
"""
import argparse
import concurrent.futures
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def spawn_and_wait(binary, args):
    """fork+exec so maxrss reflects only the target binary's address space."""
    start = time.perf_counter()
    pid = os.fork()
    if pid == 0:
        fd = os.open(os.devnull, os.O_RDWR)
        os.dup2(fd, 1)
        os.dup2(fd, 2)
        try:
            os.execv(binary, [binary, *args])
        finally:
            os._exit(127)
    _, _, usage = os.wait4(pid, 0)
    return (time.perf_counter() - start) * 1000.0, usage.ru_maxrss


C_RSS_HELPER = r"""
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/resource.h>
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    pid_t p = fork();
    if (p == 0) {
        int fd = open("/dev/null", O_RDWR);
        if (fd >= 0) { dup2(fd, 1); dup2(fd, 2); }
        execv(argv[1], argv + 1);
        _exit(127);
    }
    int status = 0;
    struct rusage ru;
    if (wait4(p, &status, 0, &ru) < 0) return 3;
    printf("%ld\n", ru.ru_maxrss);
    return 0;
}
"""


def build_rss_helper():
    import tempfile
    src = Path(tempfile.mkdtemp(prefix="idleleo-rss-")) / "rss.c"
    binary = src.with_suffix("")
    src.write_text(C_RSS_HELPER, encoding="utf-8")
    subprocess.run(["cc", "-O2", str(src), "-o", str(binary)], check=True)
    return str(binary)


def median_startup(binary, args, samples, rss_helper):
    times = []
    for _ in range(samples):
        elapsed, _ = spawn_and_wait(binary, args)
        times.append(elapsed)
    rss = []
    for _ in range(3):
        out = subprocess.check_output([rss_helper, binary, *args], text=True).strip()
        rss.append(int(out))
    return {
        "medianMs": round(statistics.median(times), 2),
        "minMs": round(min(times), 2),
        "p95Ms": round(sorted(times)[max(0, int(len(times) * 0.95) - 1)], 2),
        "maxRssKb": max(rss),
    }


def parallel_wall(binary, args, workers, total):
    start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(subprocess.run, [binary, *args], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL) for _ in range(total)]
        for future in futures:
            future.result()
    return round((time.perf_counter() - start) * 1000.0, 1)


def sha256(path):
    import hashlib
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--before", required=True)
    parser.add_argument("--after", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--samples", type=int, default=30)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    root = tempfile.mkdtemp(prefix="idleleo-bench-")
    commands = {
        "version": ["--version"],
        "help": ["--help"],
        "rill_status_json": ["--root", root, "--lang", "en", "rill", "status", "--json"],
        "cert_status_json": ["--root", root, "--lang", "en", "xray", "cert", "status", "--json"],
        "show_json": ["--root", root, "--lang", "en", "show", "--json"],
    }
    report = {
        "schemaVersion": 1,
        "binaries": {
            "before": {"path": args.before, "sha256": sha256(args.before),
                       "bytes": os.path.getsize(args.before)},
            "after": {"path": args.after, "sha256": sha256(args.after),
                      "bytes": os.path.getsize(args.after)},
        },
        "samples": args.samples,
        "commands": {},
        "parallel": {},
    }
    rss_helper = build_rss_helper()
    for name, cmd in commands.items():
        report["commands"][name] = {
            "before": median_startup(args.before, cmd, args.samples, rss_helper),
            "after": median_startup(args.after, cmd, args.samples, rss_helper),
        }
    for name, cmd, workers, total in (
        ("rill_status_16x4", ["--root", root, "--lang", "en", "rill", "status", "--json"], 4, 16),
        ("rill_status_32x8", ["--root", root, "--lang", "en", "rill", "status", "--json"], 8, 32),
    ):
        before = parallel_wall(args.before, cmd, workers, total)
        after = parallel_wall(args.after, cmd, workers, total)
        report["parallel"][name] = {
            "workers": workers, "total": total,
            "beforeMs": before, "afterMs": after,
            "speedup": round(before / after, 2) if after else None,
        }
    out_path = args.out / "startup-memory.json"
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    sys.exit(main())
