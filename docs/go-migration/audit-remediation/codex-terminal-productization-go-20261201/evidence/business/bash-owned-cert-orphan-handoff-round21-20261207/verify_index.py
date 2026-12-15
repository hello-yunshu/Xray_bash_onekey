#!/usr/bin/env python3
import hashlib, json, re, sys
from pathlib import Path
root=Path(__file__).resolve().parent
idx=json.loads((root/'evidence-index.json').read_text())
errors=[]
for row in idx['files']:
 p=root/row['path']
 if not p.is_file(): errors.append('missing: '+row['path']); continue
 b=p.read_bytes()
 if len(b)!=row['size'] or hashlib.sha256(b).hexdigest()!=row['sha256']: errors.append('hash mismatch: '+row['path'])
actual={p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file() and p.name not in {'evidence-index.json','SHA256SUMS'}}
listed={x['path'] for x in idx['files']}
for p in sorted(actual-listed): errors.append('unindexed: '+p)
for p in sorted(listed-actual): errors.append('stale index: '+p)
home_users=b'/' + b'Users' + b'/'
home_home=b'/' + b'home' + b'/'
home_root=b'/' + b'root' + b'/'
patterns=[
 re.compile(rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
 re.compile(rb'(?i)(?:vless|vmess|trojan|ss)://'),
 re.compile(re.escape(home_users)+rb'[^\s/]+'),
 re.compile(re.escape(home_home)+rb'[^\s/]+'),
 re.compile(re.escape(home_root)+rb'\.acme\.sh'),
 re.compile(rb'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',re.I),
 re.compile(rb'/\.well-known/acme-challenge/[A-Za-z0-9_-]{12,}')]
for p in root.rglob('*'):
 if not p.is_file() or p.name in {'evidence-index.json','SHA256SUMS','verify_index.py','redaction-notes.md'}: continue
 rel=p.relative_to(root)
 if rel.parts[0] not in {'logs','pty','attempts','build','replay'}: continue
 if p.parent.name=='replay' and p.suffix=='.py': continue
 b=p.read_bytes()
 for pat in patterns:
  if pat.search(b): errors.append('redaction hit: '+rel.as_posix()); break
if errors:
 print('\n'.join(errors)); sys.exit(1)
print(f'index and privacy checks: PASS ({len(listed)} files)')
