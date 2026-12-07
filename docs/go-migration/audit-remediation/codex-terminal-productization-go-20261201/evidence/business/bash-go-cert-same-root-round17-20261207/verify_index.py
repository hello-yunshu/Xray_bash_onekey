#!/usr/bin/env python3
import hashlib, json, sys
from pathlib import Path
root = Path(__file__).resolve().parent
index = json.loads((root / 'evidence-index.json').read_text())
errors=[]
for row in index['files']:
    p=root/row['path']
    if not p.is_file():
        errors.append(f"missing: {row['path']}"); continue
    b=p.read_bytes()
    if len(b)!=row['size'] or hashlib.sha256(b).hexdigest()!=row['sha256']:
        errors.append(f"mismatch: {row['path']}")
actual={p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file() and p.name not in {'evidence-index.json','SHA256SUMS'}}
listed={row['path'] for row in index['files']}
for p in sorted(actual-listed): errors.append(f"unindexed: {p}")
for p in sorted(listed-actual): errors.append(f"stale-index: {p}")
if errors:
    print('\n'.join(errors)); sys.exit(1)
print(f"index: {len(listed)} files verified; 0 missing/mismatched/unindexed")
