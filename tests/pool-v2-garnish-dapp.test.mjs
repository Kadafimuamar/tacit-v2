// The garnish prover the dapp serves (dapp/pool-v2/garnish-loader.js over dapp/pool-v2/garnish/):
// 1. its PINS are contracts/poolv2/garnish/pins.json's, and the served wasm and worker files are the pinned ones byte for byte;
// 2. kernel.js is what tools/pool-v2/bundle-garnish.mjs builds from the garnish sources (skipped without esbuild);
// 3. for the sealed-key fixture's statement (contracts/poolv2/test/fixtures/fast-real/t1.json) the served prover reports its stages and
//    makes a packet of 1 to MAX_PACKET bytes, a fresh one each time (the prover masks with fresh randomness); that its packets verify
//    through DualMode and land is tests/pool-v2-dualmode-anvil.test.mjs, which proves with this loader;
// 4. lazyGarnish fetches nothing before its first proof, and loads again after a failed load;
// 5. defaultThreads: one thread unless the page is cross-origin isolated, then one less than the cores, 2 to 8;
// 6. four threads (the mobile kernel over shared memory, the served fri-worker.js and pow-worker.js run as Node worker threads) make
//    packets for the same statement (in a browser: tests/pool-v2-garnish.browser.mjs, whose threaded packet DualMode accepts);
// 7. lazyGarnish on four threads whose workers fail to start makes the proof on one thread, and stays on one thread.
//   node tests/pool-v2-garnish-dapp.test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { Worker as NodeWorker } from 'node:worker_threads';
import { PINS, loadGarnish, lazyGarnish, defaultThreads } from '../dapp/pool-v2/garnish-loader.js';
import { sha256, bytesToHex } from '../dapp/vendor/tacit-deps.min.js';
import { ASSET, Tree, npkOf, innerOf, leafOf, extHashOf, transactInput } from '../dapp/pool-v2/model.js';
import { memoBytes } from '../tools/pool-v2/model.mjs';

let n = 0;
const ok = (name) => { n++; console.log(`ok - ${name}`); };
const G = new URL('../contracts/poolv2/garnish/', import.meta.url);
const D = new URL('../dapp/pool-v2/garnish/', import.meta.url);
const read = (u) => new Uint8Array(readFileSync(u));
const pins = JSON.parse(readFileSync(new URL('pins.json', G), 'utf8'));

// 1
assert.equal(PINS.profile, pins.profile);
assert.equal(PINS.grind_bits, pins.grind_bits);
assert.equal(PINS.max_packet_bytes, pins.max_packet_bytes);
assert.deepEqual({ ...PINS.sha256 }, pins.sha256);
for (const [f, k] of [['serial.wasm', 'kernel_serial'], ['mobile.wasm', 'kernel_mobile'], ['pow.wasm', 'pow']]) {
  assert.equal(bytesToHex(sha256(read(new URL(f, D)))), pins.sha256[k], `served ${f}`);
  assert.deepEqual(read(new URL(f, D)), read(new URL(f, G)), `served ${f} is the pinned file`);
}
for (const [f, src] of [['fri-worker.js', 'worker.js'], ['pow-worker.js', 'pow-worker.js']]) assert.deepEqual(read(new URL(f, D)), read(new URL(src, G)), `served ${f} is ${src}`);
ok('PINS are pins.json\'s; the served kernels and workers are the pinned files');

// 2
let esbuild = true;
try { createRequire(import.meta.url).resolve('esbuild'); } catch { esbuild = false; }
if (esbuild) {
  execFileSync(process.execPath, [new URL('../tools/pool-v2/bundle-garnish.mjs', import.meta.url).pathname, '--check'], { stdio: 'pipe' });
  ok('kernel.js is what bundle-garnish.mjs builds from the garnish sources');
} else console.log('skip - kernel.js rebuild check (no esbuild)');

// 3
function t1Input() {
  const FIX = JSON.parse(readFileSync(new URL('../contracts/poolv2/test/fixtures/fast-real/t1.json', import.meta.url), 'utf8'));
  const alice = 0xa11ce0000000000000000000000000000000000000000000000000000001n, bob = 0xb0b0000000000000000000000000000000000000000000000000000000002n;
  const tree = new Tree();
  const idx = tree.insertPair(leafOf(ASSET.ETH, 100_000_000n, innerOf(npkOf(alice), 1n)), 0n);
  const ext = extHashOf({ chainId: 31337n, pool: FIX.addresses.pool, asset: ASSET.ETH, recipient: FIX.addresses.recipient, exit: 9_000_000n, relayer: FIX.addresses.relayer, fee: 1_000_000n,
    caller: '0x' + '00'.repeat(20), memo0: memoBytes('T1:0'), memo1: memoBytes('T1:1'), exitData: new Uint8Array() });
  const r = transactInput({
    root: tree.root(), asset: ASSET.ETH, ins: [{ v: 100_000_000n, nk: alice, rho: 1n, index: idx, path: tree.path(idx) }, null],
    outs: [{ v: 30_000_000n, inner: innerOf(npkOf(bob), 2n) }, { v: 60_000_000n, inner: innerOf(npkOf(alice), 3n) }], publicOut: 10_000_000n, extHash: ext,
  });
  assert.deepEqual(r.pub, FIX.pub.map(BigInt), 'the rebuilt statement is the fixture\'s');
  return r;
}
const { input, pub } = t1Input();
const served = await loadGarnish({ fetchBytes: async (name) => read(new URL(name, D)) });
const stages = [];
const t0 = Date.now();
const a = await served.prove(input, pub, { onProgress: (e) => { if (stages.at(-1) !== e.stage) stages.push(e.stage); } });
const took = Date.now() - t0;
const again = await served.prove(input, pub);
served.close();
// a grind that hits within its first chunk of nonces (about 3% of proofs) reports no 'grind' stage
assert.ok(['setup,prove', 'setup,prove,grind'].includes(stages.join()), stages.join());
for (const p of [a, again]) assert.ok(p instanceof Uint8Array && p.length > 0 && p.length <= PINS.max_packet_bytes);
assert.notDeepEqual(a, again, 'each packet is masked afresh');
ok(`the served prover makes packets for the fixture statement (${a.length} and ${again.length} bytes; first proof of a visit ${(took / 1000).toFixed(1)} s on one thread)`);

// 4
const asked = [];
const lazy = lazyGarnish({ fetchBytes: async (name) => { asked.push(name); if (asked.length <= 2) throw new Error('offline'); return read(new URL(name, D)); } });
assert.equal(asked.length, 0);
await assert.rejects(lazy.prove(input, pub), /offline/);
const c = await lazy.prove(input, pub);
await lazy.close();
assert.ok(c instanceof Uint8Array && c.length > 0 && c.length <= PINS.max_packet_bytes);
ok('lazyGarnish fetches nothing until its first proof and loads again after a failed load');

// 5
assert.equal(defaultThreads({}), 1);
assert.equal(defaultThreads({ crossOriginIsolated: false, navigator: { hardwareConcurrency: 16 } }), 1);
for (const [cores, want] of [[16, 8], [9, 8], [8, 7], [4, 3], [2, 2], [1, 2], [undefined, 2]]) {
  assert.equal(defaultThreads({ crossOriginIsolated: true, navigator: { hardwareConcurrency: cores } }), want, `${cores} cores`);
}
ok('defaultThreads: 1 unless cross-origin isolated, then cores - 1 within 2 to 8');

// 6: a Web Worker over worker_threads that takes the URL the kernel module builds; as in a browser, messages wait until the script has run
const SHIM = `const { parentPort, workerData } = require('node:worker_threads');
globalThis.self = globalThis; globalThis.postMessage = (m) => parentPort.postMessage(m);
const queue = []; let ready = false;
parentPort.on('message', (data) => (ready ? self.onmessage({ data }) : queue.push(data)));
import(workerData.script).then(() => { ready = true; for (const data of queue.splice(0)) self.onmessage({ data }); });`;
const started = [];
globalThis.Worker = class {
  constructor(url) {
    started.push(String(url));
    this.w = new NodeWorker(SHIM, { eval: true, workerData: { script: String(url) } });
    this.w.on('message', (d) => this.onmessage?.({ data: d }));
    this.w.on('error', (e) => this.onerror?.({ message: String(e?.stack || e) }));
  }
  postMessage(d) { this.w.postMessage(d); }
  terminate() { this.w.terminate(); }
};
const threaded = await loadGarnish({ fetchBytes: async (name) => { asked.push(name); return read(new URL(name, D)); }, threads: 4 });
assert.ok(asked.includes('mobile.wasm'), 'four threads take the mobile kernel');
const t1 = Date.now();
const m = await threaded.prove(input, pub);
const tookThreaded = Date.now() - t1;
threaded.close();
assert.ok(m instanceof Uint8Array && m.length > 0 && m.length <= PINS.max_packet_bytes);
const want = (f) => new URL(f, D).href;
assert.equal(started.filter((u) => u === want('fri-worker.js')).length, 4, 'four FRI workers, started from the served folder');
assert.ok(started.every((u) => u === want('fri-worker.js') || u === want('pow-worker.js')), started.join());
ok(`four threads make a packet with the served workers (${m.length} bytes; first proof ${(tookThreaded / 1000).toFixed(1)} s against ${(took / 1000).toFixed(1)} s on one thread)`);

// 7
const Real = globalThis.Worker;
globalThis.Worker = class { constructor() { this.t = setTimeout(() => this.onerror?.({ message: '' }), 0); } postMessage() {} terminate() { clearTimeout(this.t); } };
const fb = lazyGarnish({ fetchBytes: async (name) => read(new URL(name, D)), threads: 4 });
assert.equal(fb.threads, 4);
const f = await fb.prove(input, pub);
assert.equal(fb.threads, 1, 'it fell back to one thread');
assert.ok(f instanceof Uint8Array && f.length > 0 && f.length <= PINS.max_packet_bytes);
const f2 = await fb.prove(input, pub);
assert.ok(f2.length > 0 && fb.threads === 1);
await fb.close();
globalThis.Worker = Real;
ok('a threaded proof whose workers fail is made on one thread, and the prover stays on one thread');

console.log(`${n} passed`);
