"""Render the garnish v2 verifier (FRI32G23) from the template verify.yul and compile it.

usage: python3 -I render.py SOLC_JS_DIR OUT [QUERIES WIDTH FIXED_HEX GRIND]   (defaults: this profile, 32 28 <root> 23)
SOLC_JS_DIR is an npm `solc` 0.8.30 package. Writes OUT/compiled.yul (the program, committed as garnish.yul) and
OUT/runtime.bin, which must equal ../smoke/garnish.bin (keccak pinned in DualMode.GARNISH_RUNTIME).
The template is the FRI17 verifier (12-byte digests, no grind). The render fills its numeric placeholders; for WIDTH != 12
the 96-bit trim and the 12-byte path stride become WIDTH bytes; for GRIND the nonce word (83) and the proof-of-work check
go after the tail and the query data moves to word 84.
"""
import re, sys, subprocess, json
from pathlib import Path
here = Path(__file__).resolve().parent
solc, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
q, w = (int(sys.argv[3]), int(sys.argv[4])) if len(sys.argv) > 4 else (32, 28)
fixed = sys.argv[5] if len(sys.argv) > 5 else '0x4f733bf9f23d716571f939ed1434bd930ad66b3a0eaf7466515250cc00000000'
g = int(sys.argv[6]) if len(sys.argv) > 6 else 23
assert re.fullmatch(r'0x[0-9a-f]{64}', fixed) and 12 <= w <= 32 and 0 <= g <= 40
out.mkdir(parents=True, exist_ok=True)
p = 52435875175126190479447740508185965837690552500527637822603658699938581184513
root = lambda n: pow(7, (p - 1) // n, p)
k = dict(WORDS=48, INVROOT=pow(root(262144), -1, p), INV7=pow(7, -1, p), P=p, INV_N=pow(8192, -1, p), W=root(8192),
         ROOT=root(262144), IW8=pow(root(8), -1, p), HALF=(p + 1) // 2, QNUM=q, FIXED=fixed)
consts = (here / '../../../dapp/pool-v2/poseidon2-bls-constants.js').read_text().split('export const DIAG4_M_1 =')[1]
for i, x in enumerate(re.findall('0x[a-f0-9]+', consts)): k[f'D{i}'] = x
s = (here / 'verify.yul').read_text()
if w != 12:
    mask = '0x' + 'ff' * (32 - w) if w < 32 else '0'
    old = 'function trim(h)->v{v:=and(h,not(0xffffffffffffffffffffffffffffffffffffffff))}'
    assert s.count(old) == 1
    s = s.replace(old, f'function trim(h)->v{{v:=and(h,not({mask}))}}')
    n0 = len(re.findall(r'add\(path,(12|24|36)\)', s))
    s = re.sub(r'add\(path,(12|24|36)\)', lambda m: f'add(path,{int(m.group(1)) // 12 * w})', s)
    assert n0 > 10, n0
if g:
    # Nonce = calldata word 83 (right after the 33-word tail), < 2^64; s := SHA(s || nonce || 13) must have g leading
    # zero bits; that s is the query seed (0x1940). Query data and the path cursor move one word, 83 -> 84.
    old = ' s:=absorb(s,50,33,9) mstore(0x1940,s) prepareBatch(z)'
    assert s.count(old) == 1
    s = s.replace(old, f' s:=absorb(s,50,33,9)\n if iszero(lt(cd(83),0x10000000000000000)){{reject(5)}}\n s:=absorb(s,83,1,13)\n if shr({256 - g},s){{reject(13)}}\n mstore(0x1940,s) prepareBatch(z)')
    for a in (' mstore(0x1800,shl(5,add(83,mul(QNUM,WORDS))))', '  query(add(83,mul(j,WORDS)),'):
        assert s.count(a) == 1
        s = s.replace(a, a.replace('83', '84'))
for key, val in k.items(): s = re.sub(r'\b' + key + r'\b', str(val), s)
(out / 'compiled.yul').write_text(s)
js = r"""
const fs=require('fs'),solc=require(process.argv[1]);
const src=fs.readFileSync(process.argv[2],'utf8');
const o=JSON.parse(solc.compile(JSON.stringify({language:'Yul',sources:{'Verifier.yul':{content:src}},settings:{evmVersion:'cancun',optimizer:{enabled:true,runs:200},outputSelection:{'*':{'*':['evm.bytecode.object']}}}})));
if(o.errors)console.error(o.errors.map(e=>e.formattedMessage).join('\n'));
if(!o.contracts)process.exit(1);
fs.writeFileSync(process.argv[3],Buffer.from(Object.values(o.contracts['Verifier.yul'])[0].evm.bytecode.object,'hex'));
"""
subprocess.run(['node', '-e', js, str(solc), str(out / 'compiled.yul'), str(out / 'runtime.bin')], check=True)
b = (out / 'runtime.bin').read_bytes()
print(json.dumps({'queries': q, 'width': w, 'grind': g, 'runtime_bytes': len(b)}))
