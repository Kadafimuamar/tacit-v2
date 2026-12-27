#!/usr/bin/env bash
# Makes tests/fixtures/garnish-job0-*.bin: three packets for the public words of job 0 (test/fixtures/garnish/job-0.pub)
# that only a prover can make, each from the honest garnish prover (garnish/fri.mjs) with one line changed:
#
#   bad-tail            the first tail coefficient is raised by one before it joins the transcript. Everything else is
#                       honest, so every Merkle opening holds and the folded value misses the tail: reject 10.
#   root-low-byte       the last byte of the witness root word is 1 (a real root ends in four zero bytes). The transcript
#                       is made with that word, so the relation and the grind hold; the first climb gives the true root,
#                       which differs from the word: reject 8.
#   fri-root-low-byte   the same in the word of the second FRI root (bit 7 of its byte 30): reject 8.
#
# tests/garnish_differential.py asks the real runtime about them and tests/garnish_differential.rs holds the Rust port
# to its answers; no edit of a real packet reaches reject 10 or a root word that differs only in its low four bytes.
#
#   usage: tests/garnish_variants.sh WORK      WORK: a folder that does not exist yet (about 1 MB)
#   needs node 24 with npm (one package from the npm registry: @noble/hashes, pinned by repro/garnish/package-lock.json),
#   git and python3. One prover run at a time, one thread, about 450 MB of memory and a minute or two each.
#
# The prover draws random masks, so a rerun writes other bytes with the same properties: rerun
# tests/garnish_differential.py afterwards, which records the answers anew. The checkout's garnish/ is never written.
# contracts/.gitignore ignores *.bin: the three files are tracked because they were added with `git add -f`.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); poolv2=$(cd "$here/../../.." && pwd); repo=$(cd "$poolv2/../.." && pwd)
W=${1:?usage: garnish_variants.sh WORK}
[ -e "$W" ] && { echo "$W exists: name a new folder" >&2; exit 1; }
mkdir -p "$W/t/contracts/poolv2" "$W/t/dapp/pool-v2"
cp -R "$poolv2/garnish" "$W/t/contracts/poolv2/garnish"
# What the prover reads from elsewhere in the repo: from the working tree, or from HEAD when a sparse checkout lacks it.
get() { if [ -f "$repo/$1" ]; then cp "$repo/$1" "$2"; else git -C "$repo" show "HEAD:$1" >"$2"; fi; }
get dapp/pool-v2/poseidon2-bls-constants.js "$W/t/dapp/pool-v2/poseidon2-bls-constants.js"
get repro/garnish/jobs.json "$W/jobs.json"
get repro/garnish/package.json "$W/t/package.json"
get repro/garnish/package-lock.json "$W/t/package-lock.json"
(cd "$W/t" && npm ci --ignore-scripts --no-audit --no-fund >/dev/null)
g="$W/t/contracts/poolv2/garnish"
python3 -I - "$g/fri.mjs" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1]); s = p.read_text()
for old, new in [
    (" e.witness();send(await commit(1));const wit=now();",
     " e.witness();{const r=await commit(1);if(process.env.GARNISH_VARIANT==='root-low-byte')r[31]=1;send(r)}const wit=now();"),
    ("  io.set(enc([send(await tree(4+j,size))]));",
     "  {const r=await tree(4+j,size);if(process.env.GARNISH_VARIANT==='fri-root-low-byte'&&j===1)r[30]=0x80;io.set(enc([send(r)]))}"),
    (" e.tail();send(io.slice(0,33*32));",
     " e.tail();if(process.env.GARNISH_VARIANT==='bad-tail'){io.set(enc([(read(io.slice(0,32))+1n)%p]),0)}send(io.slice(0,33*32));"),
]:
    assert s.count(old) == 1, old
    s = s.replace(old, new)
p.write_text(s)
PY
for v in bad-tail root-low-byte fri-root-low-byte; do
  (cd "$g" && GARNISH_VARIANT=$v node tools/prove-node.mjs "$W/jobs.json" "$W/$v" 1 0:1 >"$W/$v.json")
  cmp "$W/$v/job-0.pub" "$poolv2/test/fixtures/garnish/job-0.pub"
  cp "$W/$v/job-0.bin" "$here/fixtures/garnish-job0-$v.bin"
  echo "$v: $(wc -c <"$here/fixtures/garnish-job0-$v.bin" | tr -d ' ') bytes"
done
echo "now run: python3 -I tests/garnish_differential.py"
