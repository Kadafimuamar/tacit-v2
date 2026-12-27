#!/usr/bin/env node
// A canary for the BLS leg of the pool's verifier: one real spend proof whose eight public words are all nonzero (two notes in,
// two out, a public amount), so that the check of it does work for every word. The statement is bound to chain 0 and a pool that
// does not exist, over a tree no pool has: the proof moves nothing anywhere, it only shows that the verifier accepts it.
//
//   node tools/pool-v2/make-canary-proof.mjs <zkey> <transact.wasm> <out.json> "<note>"
//
// <zkey> has to be the key the verifier was generated from: the sealed phase-2 key (sha256 4a126477...) for TransactVerifier,
// the development key for TransactVerifierDEV. The public words are the same each run; the proof bytes are not (Groth16 blinds).
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import * as snarkjs from 'snarkjs';
import { encodeProof } from '../../dapp/pool-v2/groth16-bls.js';
import { ASSET, Tree, npkOf, innerOf, leafOf, memoBytes, extHashOf, transactInput } from './model.mjs';

const [zkeyPath, wasmPath, out, note] = process.argv.slice(2);
if (!note) { console.error('usage: make-canary-proof.mjs <zkey> <transact.wasm> <out.json> "<note>"'); process.exit(2); }
const sha = (b) => createHash('sha256').update(b).digest('hex');
const zkey = readFileSync(zkeyPath), wasm = readFileSync(wasmPath);

const A = (n) => '0x' + n.toString(16).padStart(40, '0');
const word = (x) => '0x' + BigInt(x).toString(16).padStart(64, '0');
const alice = 0xa11ce0000000000000000000000000000000000000000000000000000000001n;
const bob = 0xb0b0000000000000000000000000000000000000000000000000000000002n;
const inner = (nk, rho) => innerOf(npkOf(nk), rho);

const tree = new Tree();
const at = tree.insertPair(leafOf(ASSET.ETH, 60_000_000n, inner(alice, 101n)), leafOf(ASSET.ETH, 40_000_000n, inner(alice, 102n)));
const exit = 9_000_000n, fee = 1_000_000n;
const extHash = extHashOf({ chainId: 0n, pool: A(0xc0de), asset: ASSET.ETH, recipient: A(0xb001), exit, relayer: A(0xb002), fee, caller: A(0),
  memo0: memoBytes('canary:0'), memo1: memoBytes('canary:1'), exitData: new Uint8Array(0) });
const { input, pub } = transactInput({
  root: tree.root(), asset: ASSET.ETH,
  ins: [{ v: 60_000_000n, nk: alice, rho: 101n, index: at, path: tree.path(at) },
    { v: 40_000_000n, nk: alice, rho: 102n, index: at + 1n, path: tree.path(at + 1n) }],
  outs: [{ v: 30_000_000n, inner: inner(bob, 103n) }, { v: 60_000_000n, inner: inner(alice, 104n) }],
  publicOut: exit + fee, extHash,
});
if (pub.length !== 8 || pub.some((x) => x === 0n)) throw new Error('a public word is zero');

const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, wasm, zkey);
if (publicSignals.map(BigInt).join() !== pub.join()) throw new Error('public signals differ from the model');
const vk = await snarkjs.zKey.exportVerificationKey(zkey);
if (!(await snarkjs.groth16.verify(vk, publicSignals, proof))) throw new Error('snarkjs refused its own proof');
const bytes = encodeProof(proof);
if (bytes.length !== 2 + 1024) throw new Error('the proof is not 512 bytes');

writeFileSync(out, JSON.stringify({ note, zkeySha256: sha(zkey), proof: bytes, pub: pub.map(word) }, null, 1) + '\n');
console.log(`wrote ${out}: zkey ${sha(zkey).slice(0, 8)}, ${pub.filter((x) => x !== 0n).length} of 8 public words nonzero`);
process.exit(0);
