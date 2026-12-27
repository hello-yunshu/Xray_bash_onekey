#!/usr/bin/env python3
"""Native arm64 performance sampling: Go CLI (arm64 build of main 0d3bb445a) vs Bash v3.3.7.
Run on a fresh VM where Bash v3.3.7 is installed at /usr/bin/idleleo and Go binary at /opt/audit-b/bin/idleleo-linux-arm64.
Read-only commands only; results written to /opt/audit-b/perf/perf.json and printed.
"""
import json, os, resource, statistics, subprocess, sys, time

GO = "/opt/audit-b/bin/idleleo-linux-arm64"
BASH = "/usr/bin/idleleo"
ENV = dict(os.environ, LANG="en_US.UTF-8", LC_ALL="en_US.UTF-8")
N = 20
TIMEOUT = 20

CASES = [
    ("go_version", [GO, "--lang", "en", "--version"]),
    ("go_help", [GO, "--lang", "en", "--help"]),
    ("go_status_json", [GO, "--lang", "en", "--json", "status"]),
    ("go_stats_json", [GO, "--lang", "en", "--json", "stats"]),
    ("bash_help", [BASH, "--help"]),
    ("bash_stats_json", [BASH, "--stats", "--json"]),
]

def run_once(cmd):
    t0 = time.perf_counter()
    p = subprocess.run(cmd, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=TIMEOUT)
    dt = (time.perf_counter() - t0) * 1000.0
    return dt, p.returncode, len(p.stdout), len(p.stderr)

RSS_WRAPPER = r"""
import json, resource, subprocess, sys
cmd = json.loads(sys.argv[1])
p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss, p.returncode)
"""

def rss_kib(cmd):
    out = subprocess.check_output([sys.executable, "-c", RSS_WRAPPER, json.dumps(cmd)], env=ENV, timeout=TIMEOUT).decode().split()
    return int(out[0]), int(out[1])

results = {"capturedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "n": N, "cases": {}}
for name, cmd in CASES:
    for _ in range(2):
        try: run_once(cmd)
        except Exception: pass
    times, rcs, outs, errs = [], [], [], []
    for _ in range(N):
        dt, rc, so, se = run_once(cmd)
        times.append(dt); rcs.append(rc); outs.append(so); errs.append(se)
    rss_vals, rss_rcs = [], []
    for _ in range(5):
        v, rc = rss_kib(cmd)
        rss_vals.append(v); rss_rcs.append(rc)
    results["cases"][name] = {
        "command": " ".join(cmd),
        "runs": N,
        "rc_values": sorted(set(rcs)),
        "median_ms": round(statistics.median(times), 3),
        "min_ms": round(min(times), 3),
        "max_ms": round(max(times), 3),
        "mean_ms": round(statistics.mean(times), 3),
        "stdev_ms": round(statistics.stdev(times), 3) if len(times) > 1 else 0.0,
        "stdout_bytes": sorted(set(outs)),
        "stderr_bytes": sorted(set(errs)),
        "maxrss_kib_median_of_5": int(statistics.median(rss_vals)),
        "maxrss_kib_values": rss_vals,
        "maxrss_rc_values": sorted(set(rss_rcs)),
    }
results["sizes"] = {
    "go_binary_bytes": os.path.getsize(GO),
    "go_recover_binary_bytes": os.path.getsize("/opt/audit-b/bin/idleleo-recover-linux-arm64"),
    "bash_install_sh_bytes": os.path.getsize(os.path.realpath(BASH)),
}
print(json.dumps(results, indent=2, ensure_ascii=False))