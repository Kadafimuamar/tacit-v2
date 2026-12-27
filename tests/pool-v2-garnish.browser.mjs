// The garnish prover the dapp serves, run in a real browser: headless Chromium opens a page on a server of dapp/ that imports
// /pool-v2/garnish-loader.js and proves the sealed-key fixture's statement (contracts/poolv2/test/fixtures/fast-real/t1.json) with the
// served kernel module, wasm and worker files, as the card does at a fast spend. Twice: served with the site's headers for the front page
// (tools/site-isolation-rules.mjs: cross-origin isolated, so the loader runs its threads with fri-worker.js and pow-worker.js), and
// without them (one thread), and isolated but with the workers sent without the embedder policy (the browser refuses them: the loader
// makes the proof on one thread). Each packet, beside the fixture's BLS proof, must verify through the real DualMode on anvil
// (tests/pool-v2-dualmode-stack.mjs: ceremony BLS verifier and pinned garnish runtime); with one byte flipped it must not. The pages
// fetch nothing from another origin.
//   PLAYWRIGHT=<path to playwright-core> POOL_V2_LIB=<dir holding solady/src> [CHROMIUM=<browser executable>] node tests/pool-v2-garnish.browser.mjs
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join, normalize, extname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startStack, missing } from './pool-v2-dualmode-stack.mjs';
import { fastProof } from '../dapp/pool-v2/dualmode.js';
import { selector, word } from '../dapp/pool-v2/abi.js';
import { ASSET, Tree, npkOf, innerOf, leafOf, extHashOf, transactInput } from '../dapp/pool-v2/model.js';
import { memoBytes } from '../tools/pool-v2/model.mjs';
import { bytesToHex, hexToBytes } from '../dapp/vendor/tacit-deps.min.js';
import { isolationHeaders } from '../tools/site-isolation-rules.mjs';

if (missing().length) { console.log(`skip: ${missing().join(', ')} missing`); process.exit(0); }
const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT || 'playwright-core');
const DAPP = fileURLToPath(new URL('../dapp', import.meta.url));
const FIX = JSON.parse(readFileSync(new URL('../contracts/poolv2/test/fixtures/fast-real/t1.json', import.meta.url), 'utf8'));
const pub = FIX.pub.map(BigInt);

// the fixture's circuit input, as tests/pool-v2-dualmode-anvil.test.mjs rebuilds it
const alice = 0xa11ce0000000000000000000000000000000000000000000000000000001n, bob = 0xb0b0000000000000000000000000000000000000000000000000000000002n;
const tree = new Tree();
const idx = tree.insertPair(leafOf(ASSET.ETH, 100_000_000n, innerOf(npkOf(alice), 1n)), 0n);
const ext = extHashOf({ chainId: 31337n, pool: FIX.addresses.pool, asset: ASSET.ETH, recipient: FIX.addresses.recipient, exit: 9_000_000n, relayer: FIX.addresses.relayer, fee: 1_000_000n,
  caller: '0x' + '00'.repeat(20), memo0: memoBytes('T1:0'), memo1: memoBytes('T1:1'), exitData: new Uint8Array() });
const { input, pub: p2 } = transactInput({
  root: tree.root(), asset: ASSET.ETH, ins: [{ v: 100_000_000n, nk: alice, rho: 1n, index: idx, path: tree.path(idx) }, null],
  outs: [{ v: 30_000_000n, inner: innerOf(npkOf(bob), 2n) }, { v: 60_000_000n, inner: innerOf(npkOf(alice), 3n) }], publicOut: 10_000_000n, extHash: ext,
});
assert.deepEqual(p2, pub, 'the rebuilt statement is the fixture\'s');
// BigInts cross into the page as tagged strings
const pack = (x) => JSON.stringify(x, (_, v) => (typeof v === 'bigint' ? { $b: v.toString() } : v));

const HARNESS = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>garnish</title></head><body><script type="module">
import { lazyGarnish, defaultThreads } from '/pool-v2/garnish-loader.js';
const unpack = (s) => JSON.parse(s, (_, v) => (v && typeof v === 'object' && '$b' in v ? BigInt(v.$b) : v));
window.__prove = async (inputJson, pubJson) => {
  const g = lazyGarnish(), stages = [];
  const t0 = performance.now();
  const p = await g.prove(unpack(inputJson), unpack(pubJson), { onProgress: (e) => { if (stages.at(-1) !== e.stage) stages.push(e.stage); } });
  const ms = Math.round(performance.now() - t0);
  const after = g.threads;
  await g.close();
  return { after, hex: Array.from(p, (b) => b.toString(16).padStart(2, '0')).join(''), stages, ms, isolated: crossOriginIsolated, threads: defaultThreads() };
};
window.__ready = true;
</script></body></html>`;
const TYPES = { '.js': 'text/javascript', '.mjs': 'text/javascript', '.wasm': 'application/wasm', '.json': 'application/json' };
let workerCoep = true;
const server = createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x'), path = decodeURIComponent(u.pathname);
  // the site's headers, the harness page taking the front page's; ?bare (the page and everything it loads, by its Referer) takes none
  const bare = u.searchParams.has('bare') || /[?&]bare\b/.test(req.headers.referer || '');
  const headers = (p) => {
    if (bare) return {};
    const h = isolationHeaders(p);
    if (!workerCoep && /-worker\.js$/.test(p)) delete h['cross-origin-embedder-policy'];
    return h;
  };
  try {
    if (path === '/__garnish.html') { res.writeHead(200, { 'content-type': 'text/html', ...headers('/') }); return res.end(HARNESS); }
    const file = normalize(join(DAPP, path));
    if (!file.startsWith(DAPP + '/')) { res.writeHead(403); return res.end(); }
    const data = await readFile(file);
    res.writeHead(200, { 'content-type': TYPES[extname(file)] || 'application/octet-stream', ...headers(path) }); res.end(data);
  } catch { res.writeHead(404); res.end(); }
});
server.listen(0, '127.0.0.1');
await new Promise((r) => server.once('listening', r));
const ORIGIN = `http://127.0.0.1:${server.address().port}`;

const S = await startStack({ port: Number(process.env.PORT || 18641), poolAt: FIX.addresses.pool });
const VERIFY = selector('verifyProof(bytes,uint256[8])');
const verifies = async (proof) => {
  const p = bytesToHex(proof);
  const data = '0x' + VERIFY + word(32 * 9) + pub.map(word).join('') + word(p.length / 2) + p.padEnd(Math.ceil(p.length / 64) * 64, '0');
  return BigInt(await S.call(S.dual, data)) === 1n;
};

const browser = await chromium.launch({ headless: true, ...(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {}) });
async function run(query) {
  const page = await (await browser.newContext()).newPage();
  const foreign = [], errors = [], workers = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('request', (r) => { if (!r.url().startsWith(ORIGIN)) foreign.push(r.url()); });
  page.on('worker', (w) => workers.push(new URL(w.url()).pathname));
  await page.goto(`${ORIGIN}/__garnish.html${query}`);
  await page.waitForFunction(() => window.__ready === true);
  const r = await page.evaluate(([i, p]) => window.__prove(i, p), [pack(input), pack(pub)]);
  await page.context().close();
  assert.deepEqual(errors, []);
  assert.deepEqual(foreign, [], 'the page fetches only from its own origin');
  // a grind that hits within its first chunk of nonces (about 3% of proofs) reports no 'grind' stage
  assert.ok(['setup,prove', 'setup,prove,grind'].includes(r.stages.join()), r.stages.join());
  const packet = hexToBytes(r.hex);
  const proof = fastProof(FIX.bls, packet);
  assert.ok(await verifies(proof), 'DualMode accepts the browser\'s packet beside the fixture\'s BLS proof');
  const bad = proof.slice(); bad[600] ^= 1;
  assert.ok(!(await verifies(bad)), 'a flipped packet byte is refused');
  return { ...r, packet, workers };
}
try {
  const iso = await run('');
  assert.equal(iso.isolated, true, 'served with the front page\'s headers, the page is cross-origin isolated');
  assert.ok(iso.threads > 1, `threads ${iso.threads}`);
  assert.equal(iso.workers.filter((w) => w === '/pool-v2/garnish/fri-worker.js').length, iso.threads, iso.workers.join());
  assert.ok(iso.workers.every((w) => w === '/pool-v2/garnish/fri-worker.js' || w === '/pool-v2/garnish/pow-worker.js'), iso.workers.join());
  const one = await run('?bare');
  assert.equal(one.isolated, false);
  assert.equal(one.threads, 1);
  assert.deepEqual(one.workers, []);
  workerCoep = false;
  const fell = await run('');
  workerCoep = true;
  assert.equal(fell.isolated, true);
  assert.equal(fell.after, 1, 'the loader fell back to one thread');
  console.log(`ok - Chromium, cross-origin isolated: ${iso.threads} threads (served workers), packet ${iso.packet.length} B in ${(iso.ms / 1000).toFixed(1)} s; not isolated: one thread, ${one.packet.length} B in ${(one.ms / 1000).toFixed(1)} s; isolated with the workers refused: fell back to one thread, ${fell.packet.length} B in ${(fell.ms / 1000).toFixed(1)} s; DualMode accepts each beside the fixture's BLS proof and refuses each with a byte flipped`);
} finally {
  await browser.close();
  server.close();
  await S.stop?.();
}
