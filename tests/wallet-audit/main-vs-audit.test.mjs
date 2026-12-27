// dapp/pool-v2 on the public main branch against the same folder at the reviewed commit: which files differ, and for the differences that
// change what the code does, each side's behaviour side by side. Main's copy of the folder is read from git into a folder of its own.
// Skipped (exit 0) where the two commits are not in the repository.
//   node tests/wallet-audit/main-vs-audit.test.mjs
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { t, done } from './harness.mjs';
import { keccak_256, bytesToHex } from '../../dapp/vendor/tacit-deps.min.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const MAIN = '50085ef98e165857e3f23638d75cbaab64e5a284'; // origin/main, 2026-12-25
const AUDIT = '7c08dcbbd9746af0b896f55eb45692f1084e96d2';
const BASE = '81be7122c'; // where the two lines parted, 2026-12-17
const git = (...a) => execFileSync('git', a, { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 << 20, stdio: ['ignore', 'pipe', 'ignore'] });
try { git('cat-file', '-e', `${MAIN}^{commit}`); git('cat-file', '-e', `${AUDIT}^{commit}`); } catch { console.log('main-vs-audit: skipped, the two commits are not in this repository'); process.exit(0); }

// main's folder, beside this checkout's other dapp files (what the folder imports from outside it, the vendored libraries among them, is
// this checkout's on both sides: the comparison is of the folder)
const dir = mkdtempSync(join(tmpdir(), 'wallet-audit-main-'));
writeFileSync(join(dir, 'package.json'), '{"type":"module"}');
mkdirSync(join(dir, 'dapp', 'pool-v2'), { recursive: true });
for (const name of readdirSync(join(ROOT, 'dapp'))) if (name !== 'pool-v2') symlinkSync(join(ROOT, 'dapp', name), join(dir, 'dapp', name));
for (const f of git('ls-tree', '-r', '--name-only', MAIN, 'dapp/pool-v2').trim().split('\n').filter((f) => f.endsWith('.js'))) {
  mkdirSync(dirname(join(dir, f)), { recursive: true });
  writeFileSync(join(dir, f), execFileSync('git', ['show', `${MAIN}:${f}`], { cwd: ROOT, maxBuffer: 64 << 20, stdio: ['ignore', 'pipe', 'ignore'] }));
}
const main = (f) => import(pathToFileURL(join(dir, 'dapp', 'pool-v2', f)).href);
const audit = (f) => import(`../../dapp/pool-v2/${f}`);

try {
  await t('what differs: 9 files changed and 10 added on the reviewed side; main changed nothing in the folder since the lines parted', async () => {
    const status = git('diff', '--name-status', MAIN, AUDIT, '--', 'dapp/pool-v2').trim().split('\n').map((l) => l.split('\t'));
    const of = (s) => status.filter(([k]) => k === s).map(([, f]) => f.replace('dapp/pool-v2/', '')).sort();
    assert.deepEqual(of('M'), ['abi.js', 'artifacts.js', 'card.js', 'deployments.js', 'exits.js', 'model.js', 'relay.js', 'spend.js', 'wallet.js']);
    assert.deepEqual(of('A'), ['btc-envelopes.js', 'dualmode.js', 'garnish-loader.js', 'garnish.js', 'garnish/fri-worker.js', 'garnish/kernel.js', 'garnish/mobile.wasm', 'garnish/pow-worker.js', 'garnish/pow.wasm', 'garnish/serial.wasm']);
    assert.equal(status.length, 19, 'nothing deleted or renamed');
    // the same on both sides: the keys, the memo, the scan, the root, the proof encoding, the hash
    for (const f of ['keys.js', 'memo.js', 'scan.js', 'root.js', 'groth16-bls.js', 'poseidon2-bls.js']) assert.equal(git('rev-parse', `${MAIN}:dapp/pool-v2/${f}`), git('rev-parse', `${AUDIT}:dapp/pool-v2/${f}`), f);
    assert.ok(git('merge-base', MAIN, AUDIT).startsWith(BASE));
    assert.equal(git('log', '--format=%h', `${BASE}..${MAIN}`, '--', 'dapp/pool-v2').trim(), '', 'no commit on main touched the folder');
    assert.ok(git('log', '--format=%h', `${BASE}..${AUDIT}`, '--', 'dapp/pool-v2').trim().split('\n').length >= 10);
  });

  await t('exits.js: main lets a lock through when a clock or height is missing; the reviewed side refuses it', async () => {
    const m = await main('exits.js'), a = await audit('exits.js');
    const T = '02' + '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
    const noMemo = '0x' + bytesToHex(keccak_256(new Uint8Array(0))); // a numbered deposit's note: the memo is no bytes
    const terms = { asset: 1n, units: 5n, T, claimInner: 1n, claimMemoHash: noMemo, claimFallback: '0x' + '11'.repeat(20), refundInner: 2n, refundMemoHash: noMemo, refundFallback: '0x' + '22'.repeat(20) };
    // the caller forgot the clock: the deadline is ten years out, and until it passes the ETH has no way back if the provider never answers
    const tenYears = 1_800_000_000 + 10 * 365 * 86400;
    assert.equal(typeof m.ethFirstLockExit({ ...terms, deadline: tenYears }).exitData, 'object', 'main: no reason found, the lock is built');
    assert.throws(() => a.ethFirstLockExit({ ...terms, deadline: tenYears }), /not a number/);
    // a claim signed with no clock: main finds no reason against it, though the provider's refund may already be open
    const btc = { confs: 3, lockHeight: 100, csvBlocks: 72, tipHeight: 400 };
    assert.deepEqual(m.btcClaimReasons({ deadline: tenYears, btc }), []);
    assert.ok(a.btcClaimReasons({ deadline: tenYears, btc }).length > 0);
    // with every number given the two agree
    const ok = { ...terms, nowSecs: 1_800_000_000, deadline: 1_800_000_000 + a.ETH_FIRST_MIN_SECS + 60 };
    assert.deepEqual(m.ethFirstLockExit(ok).terms, a.ethFirstLockExit(ok).terms);
  });

  await t('abi.js: main cannot read a fast spend back (its proof is past main\'s 64 KiB limit) and has no txBTC exit; the reviewed side has both', async () => {
    const m = await main('abi.js'), a = await audit('abi.js');
    const tx = { proof: new Uint8Array(100_000).fill(1), root: 1n, asset: 2n, nf: [3n, 0n], out: [0n, 0n], recipient: '0x' + '11'.repeat(20), exit: 5n, relayer: '0x' + '22'.repeat(20), fee: 1n,
      caller: '0x' + '00'.repeat(20), memo0: new Uint8Array(), memo1: new Uint8Array(), exitData: new Uint8Array() };
    const data = a.txCall('transact', tx);
    assert.equal(data, m.txCall('transact', tx), 'the two encode a spend alike');
    assert.equal(m.decodeTxCall(data), null);
    assert.equal(a.decodeTxCall(data).tx.proof.length, 100_000);
    assert.equal(m.SEL.redeemToBitcoin, undefined); assert.equal(typeof a.SEL.redeemToBitcoin, 'string');
    assert.equal(m.exitData.taxisRedeem, undefined); assert.equal(typeof a.exitData.taxisRedeem, 'function');
    for (const k of Object.keys(m.SEL)) assert.equal(m.SEL[k], a.SEL[k], k);
  });

  await t('artifacts.js: main reads a source that never ends until memory runs out; the reviewed side stops at a limit', async () => {
    const m = await main('artifacts.js'), a = await audit('artifacts.js');
    const endless = (count) => async () => {
      let sent = 0;
      const body = new ReadableStream({ pull(c) { if (sent >= 64) return c.close(); sent++; count.bytes += 65_536; c.enqueue(new Uint8Array(65_536)); } });
      return new Response(body, { status: 200 });
    };
    const sha = 'ab'.repeat(32), cm = { bytes: 0 }, ca = { bytes: 0 };
    await assert.rejects(m.fetchPinned('https://files.example/zkey', sha, { fetchImpl: endless(cm), caches: null, maxBytes: 1 << 20 }), /not the pinned file/);
    await assert.rejects(a.fetchPinned('https://files.example/zkey', sha, { fetchImpl: endless(ca), caches: null, maxBytes: 1 << 20 }), /larger than the allowed size/);
    assert.equal(cm.bytes, 64 * 65_536, 'main took all 4 MiB before it checked the hash');
    assert.ok(ca.bytes <= (1 << 20) + 2 * 65_536, 'the reviewed side gave up just past 1 MiB');
  });

  await t('wallet.js, spend.js, relay.js: for the one deployed pool (a BLS verifier) the two ask the same and spend the same notes for the same public fields; each seals its memo with its own randomness and finds the other\'s note; only the reviewed side can spend behind DualMode', async () => {
    const { fakeChain, stubProve, RELAYER, ETH } = await import('./harness.mjs');
    const POOL = '0x' + '79'.repeat(20), ROOTK = new Uint8Array(32).fill(5), TO = '0x' + '31'.repeat(20);
    const run = async (mod, more) => {
      const { createPoolV2Wallet } = await mod('wallet.js'), { poolKeys } = await mod('keys.js'), { decodeTxCall } = await mod('abi.js');
      const chain = fakeChain(), asked = [], sent = [];
      chain.shield(5n, 1000n, poolKeys(ROOTK, { chainId: 11155111n, pool: POOL }).depositInner(0));
      const relay = { quote: async (x) => { asked.push(x); return { relayer: RELAYER, fee: '10', fees: ['10', '10', '10'], until: Date.now() + 60e3 }; }, submit: async (x) => { sent.push(x); return { id: '0x01', state: 'queued' }; } };
      const w = createPoolV2Wallet({ root: ROOTK, chainId: 11155111n, pool: POOL, deployBlock: 3n, rpc: chain.rpc, relay, prove: stubProve, relayers: [RELAYER], ...more });
      await w.withdraw({ recipient: TO, asset: ETH, units: 500n });
      return { asked, tx: decodeTxCall(sent[0].data).tx };
    };
    // what a wallet of one side, made from the root alone, holds once a spend (either side's) of that note is in the pool's log
    const holds = async (mod, more, tx) => {
      const { createPoolV2Wallet } = await mod('wallet.js'), { poolKeys } = await mod('keys.js');
      const chain = fakeChain();
      chain.shield(5n, 1000n, poolKeys(ROOTK, { chainId: 11155111n, pool: POOL }).depositInner(0));
      chain.transact(9n, tx); chain.head = 10n;
      const w = createPoolV2Wallet({ root: ROOTK, chainId: 11155111n, pool: POOL, deployBlock: 3n, rpc: chain.rpc, relay: {}, prove: stubProve, ...more });
      await w.sync();
      return w.balance(ETH);
    };
    // the deployed pool is the first preview: its entry says its notes' rho names no pool (deployments.js memoRho), as main makes them
    const m = await run(main, {}), a = await run(audit, { layout: 'bls', memoRho: 'unbound' });
    assert.deepEqual(m.asked, a.asked, 'the same quote request');
    assert.equal(m.tx.proof.length, 512); assert.equal(a.tx.proof.length, 512);
    for (const k of ['root', 'asset', 'recipient', 'exit', 'relayer', 'fee', 'caller']) assert.equal(m.tx[k], a.tx[k], k);
    assert.deepEqual(m.tx.nf, a.tx.nf); assert.equal(m.tx.out[1], 0n); assert.equal(a.tx.out[1], 0n);
    // the one output (490 of change) is sealed with other randomness on the reviewed side: its memo entropy names the spend's other output
    // too (spend.js memoEntropy, tests/wallet-audit/memo-entropy.test.mjs), so the memo's bytes and the note differ from main's. Nothing
    // reads a memo by its entropy: each side's wallet, from the root alone, finds the note the other side made
    assert.notDeepEqual(m.tx.memo0, a.tx.memo0); assert.notEqual(m.tx.out[0], a.tx.out[0]);
    assert.equal(m.tx.memo0.length, a.tx.memo0.length);
    const mainSide = [main, {}], reviewed = [audit, { layout: 'bls', memoRho: 'unbound' }];
    for (const tx of [m.tx, a.tx]) for (const side of [mainSide, reviewed]) assert.equal(await holds(...side, tx), 490n, '1000 - 500 - 10, whoever made the spend and whoever reads it');
    // the reviewed side builds the same bytes again for the same spend
    assert.deepEqual((await run(audit, { layout: 'bls', memoRho: 'unbound' })).tx, a.tx);
    // any other pool: the same memo as the reviewed side's above, and a note whose rho names the pool, which main's code does not find
    const b = await run(audit, { layout: 'bls' });
    assert.deepEqual(b.tx.memo0, a.tx.memo0); assert.deepEqual(b.tx.nf, m.tx.nf);
    assert.notEqual(b.tx.out[0], a.tx.out[0]);
    assert.equal(await holds(audit, { layout: 'bls' }, b.tx), 490n); assert.equal(await holds(main, {}, b.tx), 0n);
    // the reviewed side's default is DualMode: it reads the pool's verifier and its fastOff switch before it quotes (main never does)
    await assert.rejects(run(audit, {}), /eth_call/);
  });

  await t('deployments.js, model.js: the same pinned pool, node, relayer and proving files on both sides; the reviewed side adds the layout and the txBTC fields', async () => {
    const m = await main('deployments.js'), a = await audit('deployments.js');
    const { layout, memoRho, txbtcAsset, txbtcStopAt, ...rest } = a.deploymentConfig();
    assert.equal(layout, 'bls'); assert.equal(memoRho, 'unbound');
    assert.equal(txbtcAsset, null); assert.equal(txbtcStopAt, null); // the preview has no txBTC adapter and no stop date
    assert.deepEqual(rest, m.deploymentConfig());
    const mm = await main('model.js'), am = await audit('model.js');
    assert.equal(mm.ASSET.ETH, am.ASSET.ETH); assert.equal(mm.ASSET.TXBTC, am.ASSET.TXBTC); assert.equal(mm.ETH_UNIT, am.ETH_UNIT);
    assert.equal(mm.TXBTC_UNIT, undefined); assert.equal(am.TXBTC_UNIT, 1n);
  });
} finally { rmSync(dir, { recursive: true, force: true }); }

done('main-vs-audit');
