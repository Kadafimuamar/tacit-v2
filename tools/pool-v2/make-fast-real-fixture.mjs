#!/usr/bin/env node
// Fast mode on the real keys: one shield, then T1 (1 in, 2 out, exit + fee) proven with the SEALED phase-2 proving key for
// transact.circom (not the DEV key), a garnish v2 (FRI32G23) packet for the same eight public inputs, and the DualMode proof
// 0x00 || 512-byte BLS proof || packet. contracts/poolv2/test/FastRealKey.t.sol replays it through ShieldedPoolV2.
//
//   node tools/pool-v2/make-fast-real-fixture.mjs <keys dir> [threads]
//
// <keys dir> holds the files of the key manifest (https://ipfs.filebase.io/ipfs/QmZZxdAGepHg62WGdehMowBpBibEsWE1dTgGufc7AXcmHA):
// transact_final.zkey, transact_vk.json, transact.wasm, seal.json. Each is checked against the sha256 below (the seal's and the
// manifest's) before use; the seal's own zkey and vk hashes must be the same. Writes contracts/poolv2/test/fixtures/fast-real/t1.json.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import * as snarkjs from 'snarkjs';
import { encodeProof } from '../../dapp/pool-v2/groth16-bls.js';
import { ASSET, Tree, npkOf, innerOf, leafOf, memoBytes, extHashOf, transactInput } from './model.mjs';
import '../../contracts/poolv2/garnish/tools/web-worker.mjs';
import { trace, prepare, fast } from '../../contracts/poolv2/garnish/fri.mjs';
import { setPow } from '../../contracts/poolv2/garnish/grind.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const GARNISH = join(ROOT, 'contracts/poolv2/garnish');
const [keys, th = '8'] = process.argv.slice(2);
if (!keys) { console.error('usage: make-fast-real-fixture.mjs <keys dir> [threads]'); process.exit(2); }
const threads = Number(th);

// The sealed key (seal.json of 2026-12-16, Bitcoin block 980370, drand quicknet round 34864952) and the manifest's other files.
const PIN = {
  'transact_final.zkey': '4a126477b0c8d3d49dd6959738146ea05de0488c8bed21820117cf8815bde9e7',
  'transact_vk.json': '80ac2ecd621f1dfd10bd685427a78e77154c826ac2790664c5238e42c7e38618',
  'transact.wasm': '8d473e20a0df75d4afc32db3a6ec0def283f11ab3d7aaeb98587bed38ed6c01e',
  'seal.json': 'd5e0008f5ac14c9a533e91a4e43d9fc3807664d54684143a1b8269f4b64e9981',
};
const sha = (b) => createHash('sha256').update(b).digest('hex');
const file = {};
for (const [name, want] of Object.entries(PIN)) {
  const b = readFileSync(join(keys, name));
  if (sha(b) !== want) throw new Error(`${name}: sha256 ${sha(b)}, pinned ${want}`);
  file[name] = b;
}
const seal = JSON.parse(file['seal.json']);
if (seal.zkey_sha256 !== PIN['transact_final.zkey'] || seal.vk_sha256 !== PIN['transact_vk.json']) throw new Error('seal names other keys');
const vk = JSON.parse(file['transact_vk.json']);
if (vk.curve !== 'bls12381' || vk.nPublic !== 8) throw new Error('not the pool key');
const zkey = join(keys, 'transact_final.zkey'), wasm = join(keys, 'transact.wasm');
// the proving key's own verifying key is the sealed one
const vkOfZkey = await snarkjs.zKey.exportVerificationKey(zkey);
if (JSON.stringify(vkOfZkey) !== JSON.stringify(vk)) throw new Error('zkey and sealed vk differ');

// The garnish's pinned assets.
const pins = JSON.parse(readFileSync(join(GARNISH, 'pins.json'), 'utf8'));
const kernelName = threads === 1 ? 'serial.wasm' : 'mobile.wasm';
const kernel = readFileSync(join(GARNISH, kernelName));
if (sha(kernel) !== pins.sha256[threads === 1 ? 'kernel_serial' : 'kernel_mobile']) throw new Error('kernel pin');
const pow = readFileSync(join(GARNISH, 'pow.wasm'));
if (sha(pow) !== pins.sha256.pow) throw new Error('pow pin');
setPow(await WebAssembly.compile(pow));

// Fixed addresses (ShieldedPoolV2.t.sol's: extHash binds the chain and the pool). The defaults make test/fixtures/fast-real/t1.json;
// a deployment elsewhere binds its own pool and chain: POOL_ADDR=0x… CHAIN_ID=n OUT=path (test/runs/fast-deploy-smoke.sh does this for
// the pool DeployPoolV2 lands). VARIANT=b makes a second statement (another exit/fee split, so another extHash), used to check that the
// two legs are bound to one statement.
const A = (n) => '0x' + n.toString(16).padStart(40, '0');
const ADDR = { pool: process.env.POOL_ADDR ?? '0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9', recipient: A(0xb001), relayer: A(0xb002) };
const CHAIN_ID = BigInt(process.env.CHAIN_ID ?? '31337');
const VARIANT = process.env.VARIANT ?? '';
if (VARIANT !== '' && VARIANT !== 'b') throw new Error(`VARIANT ${VARIANT}: only "b"`);
const EMPTY = new Uint8Array(0);
const hex = (b) => '0x' + Buffer.from(b).toString('hex');
const word = (x) => '0x' + BigInt(x).toString(16).padStart(64, '0');
const alice = { nk: 0xa11ce0000000000000000000000000000000000000000000000000000001n };
const bob = { nk: 0xb0b0000000000000000000000000000000000000000000000000000000002n };
const innerFor = (who, rho) => innerOf(npkOf(who.nk), rho);

// S1: alice shields 1 ETH.
const tree = new Tree();
const s1Inner = innerFor(alice, 1n);
const s1Leaf = leafOf(ASSET.ETH, 100_000_000n, s1Inner);
const s1Index = tree.insertPair(s1Leaf, 0n);
const shield = { who: 'alice', asset: word(ASSET.ETH), units: '100000000', inner: word(s1Inner), leaf: word(s1Leaf), index: Number(s1Index), rootAfter: word(tree.root()) };

// T1: alice's note in; 0.3 ETH to bob and 0.6 ETH change; 0.09 ETH out to the recipient and 0.01 ETH to the relayer.
const memo0 = memoBytes('T1:0'), memo1 = memoBytes('T1:1');
const root = tree.root();
const exit = VARIANT === 'b' ? 8_000_000n : 9_000_000n, fee = VARIANT === 'b' ? 2_000_000n : 1_000_000n;
const ext = extHashOf({ chainId: CHAIN_ID, pool: ADDR.pool, asset: ASSET.ETH, recipient: ADDR.recipient, exit, relayer: ADDR.relayer, fee, caller: A(0), memo0, memo1, exitData: EMPTY });
const { input, pub } = transactInput({
  root, asset: ASSET.ETH,
  ins: [{ v: 100_000_000n, nk: alice.nk, rho: 1n, index: s1Index, path: tree.path(s1Index) }, null],
  outs: [{ v: 30_000_000n, inner: innerFor(bob, 2n) }, { v: 60_000_000n, inner: innerFor(alice, 3n) }],
  publicOut: exit + fee, extHash: ext,
});

// The BLS leg on the sealed key.
let t0 = performance.now();
const { proof, publicSignals } = await snarkjs.groth16.fullProve(structuredClone(input), wasm, zkey);
const blsMs = performance.now() - t0;
if (publicSignals.map(BigInt).join() !== pub.join()) throw new Error('public signals differ from the model');
if (!(await snarkjs.groth16.verify(vk, publicSignals, proof))) throw new Error('snarkjs refused its own proof under the sealed vk');
const bls = encodeProof(proof);
if (bls.length !== 2 + 1024) throw new Error('BLS proof is not 512 bytes');

// The garnish leg on the same statement.
const t = trace(structuredClone(input));
if (t.pub.length !== 8 || !t.pub.every((x, i) => x === pub[i])) throw new Error('garnish statement differs from the BLS statement');
t0 = performance.now();
const c = await prepare(kernel.buffer.slice(kernel.byteOffset, kernel.byteOffset + kernel.length), t, threads, null);
const setupMs = performance.now() - t0;
let packet, stats;
try { ({ proof: packet, stats } = await fast(t, c)); } finally { c.dispose(); }
if (!packet.length || packet.length > pins.max_packet_bytes) throw new Error('packet length');
const combined = Buffer.concat([Buffer.from([0]), Buffer.from(bls.slice(2), 'hex'), Buffer.from(packet)]);
if (combined.length - 1 > pins.fast_max_proof_bytes) throw new Error('over FAST_MAX_PROOF');

// The tree after T1, for the test's root check.
tree.insertPair(pub[4], pub[5]);
const out = {
  note: 'Fast mode on the sealed phase-2 key (not DEV) and a real garnish v2 packet. tools/pool-v2/make-fast-real-fixture.mjs',
  keys: Object.fromEntries(Object.entries(PIN).map(([k, v]) => [k, v])),
  seal: { head_sha256: seal.head_sha256, bitcoin_height: seal.bitcoin_height, quicknet_round: seal.quicknet_round, beacon: seal.beacon },
  garnish: { profile: pins.profile, runtime_keccak: pins.runtime_keccak, kernel: kernelName, threads },
  chainId: CHAIN_ID.toString(), addresses: ADDR, emptyRoot: word(new Tree().root()), shield,
  tx: {
    root: word(root), asset: word(ASSET.ETH), nf: [word(pub[2]), word(pub[3])], out: [word(pub[4]), word(pub[5])],
    recipient: ADDR.recipient, exit: exit.toString(), relayer: ADDR.relayer, fee: fee.toString(), caller: A(0),
    memo0: hex(memo0), memo1: hex(memo1), exitData: '0x',
  },
  pub: pub.map(word), extHash: word(ext), rootAfter: word(tree.root()),
  bls, packetBytes: packet.length, proofBytes: combined.length, proof: hex(combined),
  timing: { bls_ms: Math.round(blsMs), garnish_setup_ms: Math.round(setupMs), garnish: stats },
};
const file_out = process.env.OUT ?? join(ROOT, 'contracts/poolv2/test/fixtures/fast-real', 't1.json');
mkdirSync(dirname(file_out), { recursive: true });
writeFileSync(file_out, JSON.stringify(out, null, 1));
console.log(JSON.stringify({ proofBytes: combined.length, packetBytes: packet.length, timing: out.timing }));
process.exit(0);
