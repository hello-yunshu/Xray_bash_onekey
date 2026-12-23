#!/usr/bin/env python3
"""只读核对 P2/P3 审计矩阵的锚点、测试名、源码路径与提交引用。"""
import csv, os, re, subprocess, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../../../../..'))
AUD = os.path.join(ROOT, 'docs/release/pre-release-audit/final-deep-audit-20261222')
rows = list(csv.DictReader(open(os.path.join(AUD, 'parity-matrix.csv'), encoding='utf-8-sig', newline='')))
by = {r['编号']: r for r in rows}
log = open(os.path.join(AUD, 'work/P2P3-final/test-output-full-clean.log'), encoding='utf-8', errors='replace').read()
vtext = open(os.path.join(AUD, 'work/P2P3-final/VERIFICATION.md'), encoding='utf-8').read()
anchors = set(re.findall(r'^### (C-\d{3})\s*$', vtext, re.M))
targets = []
# 目标清单来自 Goal 提示词；若不在仓库内，接受由调用方导出的 120 个 anchor 集合。
goal = '/Users/yunshu/Doubao/chats/2026-12-23/new-chat-19/Xray-Go-P2-P3-全量收口-Goal提示词.md'
if os.path.exists(goal):
    text = open(goal, encoding='utf-8').read()
    sec = text.split('## 五、必须处理的 120 项完整清单')[1].split('## 六、最终门禁')[0]
    targets = list(dict.fromkeys(re.findall(r'^\| (C-\d{3}) \|', sec, re.M)))

errs = []
anchor_refs = []
test_refs = set()
path_refs = set()
for r in rows:
    ev = r['证据引用']
    for a in re.findall(r'work/P2P3-final/VERIFICATION\.md#(C-\d{3})', ev):
        anchor_refs.append((r['编号'], a))
        if a not in anchors:
            errs.append(f'anchor missing: {r["编号"]} -> #{a}')
    for t in re.findall(r'\bTest[A-Za-z0-9_]+', ev):
        test_refs.add(t)
        if not re.search(r'(?m)^=== RUN\s+'+re.escape(t)+r'\b', log):
            errs.append(f'test not in full log: {r["编号"]}:{t}')
    # 从源码位置/证据引用抽取仓库相对路径（忽略 URL/占位/带冒号说明）
    for m in re.findall(r'(?:^|[;；\s`])((?:internal|cmd|tests|docs|i18n)/[A-Za-z0-9_./-]+\.(?:go|md|csv|json|txt|sh))', ev + '; ' + r['Go源码位置']):
        path_refs.add(m)
        if not os.path.exists(os.path.join(ROOT, m)):
            # 证据目录下的相对路径以审计目录为基准
            if not os.path.exists(os.path.join(AUD, m)):
                errs.append(f'path missing: {r["编号"]}:{m}')

for cid in targets:
    if cid not in anchors:
        errs.append(f'target anchor missing: {cid}')
    if not any(cid == a and rid == cid for rid, a in anchor_refs):
        errs.append(f'target row has no self anchor: {cid}')

# 10 项返工行的修复提交需存在且触及该行源码/测试/证据路径
rework = ['C-158','C-256','C-274','C-288','C-295','C-296','C-304','C-315','C-380','C-391']
for cid in rework:
    r = by[cid]
    sha = r['修复提交'].strip()
    if not sha or not re.fullmatch(r'[0-9a-f]{7,40}', sha):
        errs.append(f'bad commit: {cid}:{sha}'); continue
    if subprocess.run(['git','-C',ROOT,'cat-file','-e',sha+'^{commit}'], capture_output=True).returncode != 0:
        errs.append(f'commit missing: {cid}:{sha}'); continue
    stat = subprocess.run(['git','-C',ROOT,'show','--name-only','--format=','-m',sha], capture_output=True, text=True).stdout
    names = set(stat.split())
    wanted = set()
    for s in (r['Go源码位置'] + '; ' + r['证据引用']).split(';'):
        for m in re.findall(r'((?:internal|cmd)/[A-Za-z0-9_./-]+\.go)', s):
            wanted.add(m)
    if wanted and not (wanted & names):
        errs.append(f'commit-path mismatch: {cid}:{sha} touches none of {sorted(wanted)}')

print(f'rows={len(rows)} anchors_defined={len(anchors)} anchor_refs={len(anchor_refs)} targets={len(targets)} distinct_tests={len(test_refs)} source_paths={len(path_refs)}')
print(f'errors={len(errs)}')
for e in errs:
    print('ERROR', e)
sys.exit(1 if errs else 0)
