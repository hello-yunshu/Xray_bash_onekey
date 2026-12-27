import json, os, resource, statistics, subprocess, sys, time
GO="/opt/audit-c/bin/idleleo-linux-arm64"
ENV=dict(os.environ, LANG="en_US.UTF-8", LC_ALL="en_US.UTF-8")
cmd=[GO,"--lang","en","--json","status"]
times=[]; rcs=[]; outs=[]
for i in range(20):
    t0=time.perf_counter(); p=subprocess.run(cmd,env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20); dt=(time.perf_counter()-t0)*1000
    if i>=2: times.append(dt); rcs.append(p.returncode); outs.append(len(p.stdout))
print(json.dumps({"command":" ".join(cmd),"runs":len(times),"rc_values":sorted(set(rcs)),"median_ms":round(statistics.median(times),3),"min_ms":round(min(times),3),"max_ms":round(max(times),3),"mean_ms":round(statistics.mean(times),3),"stdev_ms":round(statistics.stdev(times),3),"stdout_bytes":sorted(set(outs))}, indent=2))
