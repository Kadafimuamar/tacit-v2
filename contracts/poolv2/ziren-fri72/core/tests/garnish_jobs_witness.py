#!/usr/bin/env python3
"""Writes tests/fixtures/garnish-jobs-witness.txt: the spend witnesses of the synthetic jobs whose garnish packets are in
contracts/poolv2/test/fixtures/garnish (jobs 0 to 2 of repro/garnish/jobs.json, the file garnish/tools/prove-node.mjs
proved them from). tests/garnish_packets.rs runs the native spend relation on each witness and holds the packet's public
words to the result.

usage: python3 -I tests/garnish_jobs_witness.py      (from contracts/poolv2/ziren-fri72/core)
jobs.json is read from the working tree, or from HEAD with git when the checkout is sparse and does not hold it.
A line of the output is a field name and its values in decimal; `job N` starts a job.
"""
import json, subprocess
from pathlib import Path

here = Path(__file__).resolve().parent
repo = here.parents[4]
path = repo / 'repro/garnish/jobs.json'
text = path.read_text() if path.exists() else subprocess.run(['git', '-C', str(repo), 'show', 'HEAD:repro/garnish/jobs.json'], check=True, capture_output=True, text=True).stdout
jobs = json.loads(text)
lines = ['# Spend witnesses of the synthetic garnish jobs 0 to 2 (repro/garnish/jobs.json): written by tests/garnish_jobs_witness.py.']
for n in range(3):
    j = jobs[n]
    lines.append(f'job {n}')
    for key in ('root', 'asset', 'publicOut', 'extHash'):
        lines.append(f'{key} {j[key]}')
    for key in ('nf', 'out', 'inV', 'inNk', 'inRho', 'inIndex', 'outV', 'outInner'):
        assert len(j[key]) == 2
        lines.append(f'{key} {" ".join(j[key])}')
    for i in range(2):
        assert len(j['inPath'][i]) == 32
        lines.append(f'inPath{i} {" ".join(j["inPath"][i])}')
(here / 'fixtures' / 'garnish-jobs-witness.txt').write_text('\n'.join(lines) + '\n')
