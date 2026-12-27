// Pool v2 spends for DualMode through the real contracts on anvil --hardfork osaka (tests/pool-v2-dualmode-stack.mjs: this checkout's
// DualMode, ShieldedPoolV2, ceremony TransactVerifier and pinned garnish v2 runtime, built with solc 0.8.39 and the pool's forge settings).
//
// 1. The sealed-key fixture (contracts/poolv2/test/fixtures/fast-real/t1.json): its proof rebuilt by dualmode.js fastProof verifies through
//    DualMode with the ceremony BLS verifier and the garnish runtime, and its transact lands; malformed bytes are refused (bare BLS, no
//    packet, a byte short or over FAST_MAX_PROOF, another mode byte, a flipped byte); a fresh garnish packet made by dapp/pool-v2/garnish.js
//    on this machine for the same statement verifies with the fixture's BLS proof and lands too.
// 2. Fast mode switched off by DualMode's own tripDead: refused while the BLS leg works, taken once it does not (its code swapped on anvil
//    for one that reverts). The wallet's read says so and DualMode refuses the fast proof. The same packet alone (dualmode.js aloneProof)
//    is refused before the switch and lands after it. Section 3 turns the switch both ways by writing its storage slot.
// 3. Slow mode: batches of 1, 2, 3, 16 and 256 published (the stream a stand-in that settles every receipt): the Published id is
//    dualmode.js batchId and its data the leaves. Until the switch a branch is taken only with the spend's BLS proof behind it (T1's has
//    one: none, a flipped one and another statement are refused); once off every branch slowProof makes verifies, from the pool and from
//    nowhere else, and T1 spends slow in a batch of 3.
// 4. Gas: T1's execution metered in each mode (fast, slow, and its packet alone with fast mode off) against worker/src/pool-v2-relay.js
//    VERIFY_EXTRA, the gas each transaction used against EIP-7623's formula, and the relay's limits for it.
// 5. End to end with a BLS stand-in (no sealed-key proof exists for a new statement): a wallet withdraws through the real relay API and
//    sender (tests/pool-v2-anvil.mjs startRelay), proving fast with the real garnish; the spend lands and the fee covers the gas.
//    Then the switch is thrown by tripDead and the same wallet spends with the packet alone (no BLS proof is made). A relayer still on the
//    code that priced no such spend (a stand-in answering its quote "mode is bls, fast or slow") has the wallet say to use the person's
//    own account, and a withdrawal and a transfer sent from one land through the real garnish runtime, DualMode and pool. Through this
//    checkout's relay API and sender a withdrawal and a transfer with the packet alone are quoted as 'alone', kept, sent and land, and
//    each fee covers its gas; the same withdrawal in the fast form, handed to the API first, is refused before it is kept.
//
//   POOL_V2_LIB=<dir holding solady/src at the pinned commit> node tests/pool-v2-dualmode-anvil.test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { startStack, missing, UNIT } from './pool-v2-dualmode-stack.mjs';
import { startRelay } from './pool-v2-anvil.mjs';
import {
  fastProof, aloneProof, proofShape, leafOf, batchRoot, batchId, slowProof, calldataTokens, txGasUsed, readVerifier, readFastOff, readAccepted, FAST_MAX_PROOF,
} from '../dapp/pool-v2/dualmode.js';
import { loadGarnish } from '../dapp/pool-v2/garnish-loader.js';
import { createPoolV2Wallet } from '../dapp/pool-v2/wallet.js';
import { makeRelay } from '../dapp/pool-v2/relay.js';
import { txCall, decodeTxCall, shieldCall, selector, word, topicOf } from '../dapp/pool-v2/abi.js';
import { ASSET, Tree, npkOf, innerOf, leafOf as noteLeaf, extHashOf, transactInput, toBytes } from '../dapp/pool-v2/model.js';
import { memoBytes } from '../tools/pool-v2/model.mjs';
import { bytesToHex, hexToBytes, concatBytes } from '../dapp/vendor/tacit-deps.min.js';
import * as relayLib from '../worker/src/pool-v2-relay.js';

if (missing().length) { console.log(`skip pool-v2 dualmode anvil: ${missing().join(', ')} missing`); process.exit(0); }
let n = 0;
const ok = (name) => { n++; console.log(`ok - ${name}`); };
const hex = (b) => '0x' + bytesToHex(b);
const big = (x) => BigInt(x);
const FIX = JSON.parse(readFileSync(new URL('../contracts/poolv2/test/fixtures/fast-real/t1.json', import.meta.url), 'utf8'));
const pub = FIX.pub.map(big);
const fixTx = { ...FIX.tx, root: big(FIX.tx.root), asset: big(FIX.tx.asset), nf: FIX.tx.nf.map(big), out: FIX.tx.out.map(big), exit: big(FIX.tx.exit), fee: big(FIX.tx.fee) };
const VERIFY = selector('verifyProof(bytes,uint256[8])');
const verifyCall = (proof, words) => {
  const p = proof instanceof Uint8Array ? bytesToHex(proof) : String(proof).replace(/^0x/, '');
  return '0x' + VERIFY + word(32 * 9) + words.map(word).join('') + word(p.length / 2) + p.padEnd(Math.ceil(p.length / 64) * 64, '0');
};
const isTrue = (r) => BigInt(r) === 1n;
const publishCall = (pool, leaves) => '0x' + selector('publish(address,bytes32[],bytes)') + word(pool) + word(96) + word(96 + 32 + 32 * leaves.length)
  + word(leaves.length) + leaves.map((l) => bytesToHex(l)).join('') + word(0);
const PUBLISHED = topicOf('Published(bytes32,address,bytes32[])');

// the garnish prover the dapp serves (garnish-loader.js over dapp/pool-v2/garnish/: the bundled kernel module and the pinned serial and pow
// kernels, one thread), read from disk instead of fetched
const D = new URL('../dapp/pool-v2/garnish/', import.meta.url);
const garnish = await loadGarnish({ fetchBytes: async (name) => new Uint8Array(readFileSync(new URL(name, D))) });

// T1's circuit input, rebuilt as make-fast-real-fixture.mjs builds it (the statement its BLS proof is for)
function t1Input() {
  const alice = 0xa11ce0000000000000000000000000000000000000000000000000000001n, bob = 0xb0b0000000000000000000000000000000000000000000000000000000002n;
  const tree = new Tree();
  const s1Leaf = noteLeaf(ASSET.ETH, 100_000_000n, innerOf(npkOf(alice), 1n));
  const idx = tree.insertPair(s1Leaf, 0n);
  const ext = extHashOf({ chainId: 31337n, pool: FIX.addresses.pool, asset: ASSET.ETH, recipient: FIX.addresses.recipient, exit: 9_000_000n, relayer: FIX.addresses.relayer, fee: 1_000_000n,
    caller: '0x' + '00'.repeat(20), memo0: memoBytes('T1:0'), memo1: memoBytes('T1:1'), exitData: new Uint8Array() });
  return transactInput({
    root: tree.root(), asset: ASSET.ETH, ins: [{ v: 100_000_000n, nk: alice, rho: 1n, index: idx, path: tree.path(idx) }, null],
    outs: [{ v: 30_000_000n, inner: innerOf(npkOf(bob), 2n) }, { v: 60_000_000n, inner: innerOf(npkOf(alice), 3n) }], publicOut: 10_000_000n, extHash: ext,
  });
}

const S = await startStack({ port: Number(process.env.PORT || 18631), poolAt: FIX.addresses.pool });
const shield = (stack) => stack.send(stack.accounts[2], stack.pool, shieldCall(big(FIX.shield.asset), big(FIX.shield.units), big(FIX.shield.inner)), { value: 10n ** 18n });
await shield(S);
assert.equal(big(await S.call(S.pool, '0x' + selector('root()'))), big(FIX.shield.rootAfter), 'the Solidity tree is the JS tree');
const measured = {};

// ── 1. the fixture through the real DualMode ──
{
  const shape = proofShape(FIX.proof);
  const proof = fastProof(FIX.bls, shape.packet);
  assert.equal(hex(proof), FIX.proof);
  assert.ok(isTrue(await S.call(S.dual, verifyCall(proof, pub))), 'DualMode accepts the rebuilt proof');
  const refused = {
    'the bare BLS proof': hexToBytes(FIX.bls.slice(2)),
    'no packet': proof.subarray(0, 513),
    'a byte short': proof.subarray(0, proof.length - 1),
    'mode byte 2': concatBytes(Uint8Array.of(2), proof.subarray(1)),
    'mode byte 1 (slow, unpublished)': concatBytes(Uint8Array.of(1), proof.subarray(1, 5)),
    'a flipped packet byte': (() => { const b = proof.slice(); b[700] ^= 1; return b; })(),
    'a flipped BLS byte': (() => { const b = proof.slice(); b[100] ^= 1; return b; })(),
    'over FAST_MAX_PROOF': concatBytes(proof, new Uint8Array(1 + FAST_MAX_PROOF - proof.length + 1)),
    'empty': new Uint8Array(0),
  };
  for (const [why, b] of Object.entries(refused)) assert.ok(!isTrue(await S.call(S.dual, verifyCall(b, pub))), why);
  assert.ok(!isTrue(await S.call(S.dual, verifyCall(proof, pub.map((x, i) => (i === 7 ? x ^ 1n : x))))), 'another extHash');
  ok(`the sealed-key fixture: fastProof's bytes verify through DualMode (ceremony BLS + garnish runtime); ${Object.keys(refused).length + 1} malformed or mismatched proofs refused`);

  // a fresh packet made here for the same statement
  const { input, pub: p2 } = t1Input();
  assert.deepEqual(p2, pub, 'the rebuilt T1 statement is the fixture\'s');
  const events = [];
  const t0 = performance.now();
  const packet = await garnish.prove(input, p2, { onProgress: (e) => events.push(e) });
  const ms = Math.round(performance.now() - t0);
  assert.notEqual(bytesToHex(packet), bytesToHex(shape.packet), 'fresh masks: another packet');
  const fresh = fastProof(FIX.bls, packet);
  assert.ok(isTrue(await S.call(S.dual, verifyCall(fresh, pub))), 'DualMode accepts the fresh packet with the fixture\'s BLS proof');
  assert.deepEqual(events.slice(0, 2).map((e) => e.stage), ['setup', 'prove']);
  const grinds = events.filter((e) => e.stage === 'grind');
  assert.ok(grinds.every((e, i) => e.expected === 2 ** 23 && (i === 0 || e.tries > grinds[i - 1].tries)), 'grind progress counts up');
  await assert.rejects(garnish.prove(input, p2.map((x, i) => (i === 7 ? x + 1n : x))), /other public inputs/);
  measured.fresh = fresh;
  ok(`a fresh garnish packet (${packet.length} B, ${ms} ms on one thread, ${grinds.length} grind reports) verifies with the fixture's BLS proof`);
}

// ── 2. fastOff ──
const T1_ALONE = hex(aloneProof(proofShape(FIX.proof).packet)); // the fixture's packet by itself
{
  const v = await readVerifier(S.rpc, S.pool);
  assert.equal(v, S.dual);
  assert.equal(await readFastOff(S.rpc, v), false);
  assert.ok(!isTrue(await S.call(S.dual, verifyCall(T1_ALONE, pub))), 'the packet alone is refused while fast mode is on');
  const early = await S.send(S.accounts[3], S.pool, txCall('transact', { ...fixTx, proof: T1_ALONE }), { gas: 16_000_000, allowRevert: true });
  assert.equal(early.status, '0x0', 'and the pool refuses that spend');
  // the switch as the contract throws it, by anyone: refused while the BLS leg answers the canary, thrown once it does not
  const tripDead = (opts) => S.send(S.accounts[3], S.dual, '0x' + selector('tripDead()'), { gas: 5_000_000, ...opts });
  assert.equal((await tripDead({ allowRevert: true })).status, '0x0', 'tripDead while the BLS leg works');
  assert.equal(await readFastOff(S.rpc, v), false);
  const before = await S.snapshot();
  await S.rpc('anvil_setCode', [S.bls, '0x5f5ffd']); // the leg reverts, as a verifier whose precompiles are gone would
  await tripDead();
  assert.equal(await readFastOff(S.rpc, v), true, 'the wallet reads the switch');
  assert.ok(!isTrue(await S.call(S.dual, verifyCall(FIX.proof, pub))), 'a fast proof is refused once fastOff is set');
  const r = await S.send(S.accounts[3], S.pool, txCall('transact', { ...fixTx, proof: FIX.proof }), { gas: 16_000_000, allowRevert: true });
  assert.equal(r.status, '0x0', 'and the pool refuses the spend');
  assert.ok(isTrue(await S.call(S.dual, verifyCall(T1_ALONE, pub))), 'the packet alone is taken once fast mode is off');
  assert.ok(!isTrue(await S.call(S.dual, verifyCall(T1_ALONE, pub.map((x, i) => (i === 7 ? x ^ 1n : x))))), 'for its own statement only');
  const torn = hexToBytes(T1_ALONE.slice(2)); torn[188] ^= 1;
  assert.ok(!isTrue(await S.call(S.dual, verifyCall(torn, pub))), 'and only whole');
  const late = await S.send(S.accounts[3], S.pool, txCall('transact', { ...fixTx, proof: T1_ALONE }), { gas: 16_000_000 });
  assert.equal(late.status, '0x1', 'and its spend lands');
  await S.revert(before); // the leg's code and the flag back
  assert.equal(await readFastOff(S.rpc, v), false);
  ok('fastOff by tripDead: refused while the BLS leg works, thrown once it does not; then the fixture proof and its transact are refused, and its packet alone (refused before) lands');
}

// ── 3. slow mode against DualMode's own fold, id and BLS tail ──
{
  const other = (k) => pub.map((x, i) => (i === 2 ? x ^ BigInt(k + 1) : x));
  const flipped = hexToBytes(FIX.bls.slice(2)); flipped[100] ^= 1;
  const unread = new Uint8Array(512).fill(9);
  let branches = 0;
  for (const count of [1, 2, 3, 16, 256]) {
    const at = count === 1 ? 0 : Math.floor(count / 2);
    const pubs = Array.from({ length: count }, (_, k) => (k === at ? pub : other(k * 7919 + count)));
    const leaves = pubs.map(leafOf);
    const r = await S.send(S.accounts[4], S.dual, publishCall(S.pool, leaves), { gas: 15_000_000 });
    const log = r.logs.find((l) => l.topics[0] === PUBLISHED);
    const id = batchId({ chainId: 31337n, dualMode: S.dual, pool: S.pool, count, root: batchRoot(leaves) });
    assert.equal(log.topics[1], hex(id), `Published id of ${count} = batchId`);
    assert.equal(log.data, '0x' + word(32) + word(count) + leaves.map((l) => bytesToHex(l)).join(''), `Published carries the ${count} leaves`);
    assert.ok(await readAccepted(S.rpc, S.dual, id));
    const idxs = count <= 16 ? pubs.map((_, k) => k) : [0, 1, 127, at, 254, 255];
    const takes = async (proof, words, from = S.pool) => isTrue(await S.call(S.dual, verifyCall(proof, words), from));
    // until the switch the branch carries the spend's BLS proof, and the leg reads it: T1's statement, at `at`, is the one that has one
    assert.ok(await takes(slowProof(leaves, at, FIX.bls), pub), `count ${count}: T1 behind its branch, with its BLS proof`);
    assert.ok(!(await takes(slowProof(leaves, at, FIX.bls), pub, S.accounts[5])), 'from another caller');
    assert.ok(!(await takes(slowProof(leaves, at), pub)), 'the branch alone, fast mode still on');
    assert.ok(!(await takes(slowProof(leaves, at, flipped), pub)), 'a BLS proof the leg refuses');
    for (const k of idxs.filter((i) => i !== at)) assert.ok(!(await takes(slowProof(leaves, k, FIX.bls), pubs[k])), `count ${count} index ${k}: another statement's BLS proof`);
    // once fast mode is off: the branch alone, or with 512 bytes nobody reads
    await S.setFastOff(true);
    assert.equal(await readFastOff(S.rpc, S.dual), true);
    for (const k of idxs) {
      const proof = slowProof(leaves, k);
      assert.ok(await takes(proof, pubs[k]), `count ${count} index ${k} from the pool`);
      assert.ok(await takes(slowProof(leaves, k, unread), pubs[k]), 'with a tail nobody reads');
      assert.ok(!(await takes(proof, pubs[k], S.accounts[5])), 'from another caller');
      if (count > 1) assert.ok(!(await takes(proof, pubs[(k + 1) % count])), 'another statement');
      branches++;
    }
    await S.setFastOff(false);
    assert.equal(await readFastOff(S.rpc, S.dual), false);
    if (count === 3) measured.slow3 = slowProof(leaves, at, FIX.bls);
    if (count === 256) measured.slow256 = slowProof(leaves, at, FIX.bls);
  }
  ok(`slow mode: 5 batches published, each Published id = batchId; until the switch T1 verifies behind its branch with its BLS proof and with no other or none; once off ${branches} branches verify, from the pool only`);
}

// ── 4. the spends land; gas against the formula and the relay's limits ──
{
  const info = {
    chainId: '31337', address: S.accounts[3], contracts: { pool: S.pool }, assets: { [String(ASSET.ETH)]: { weiPerUnit: String(UNIT) } },
    gasPriceWei: '1', needPriceWei: '1', maxFeeWei: '1', tip: '0',
  };
  const quoted = { fast: relayLib.limitFor(info, 'pool', 2, 'fast'), alone: relayLib.limitFor(info, 'pool', 2, 'alone'), slow: relayLib.limitFor(info, 'pool', 2, 'slow') };
  // the fresh packet of section 1 by itself (a fast proof is 0x00, 512 bytes of BLS proof, then the packet)
  const freshAlone = hex(aloneProof(measured.fresh.subarray(513)));
  let snap = await S.snapshot();
  const rows = [];
  for (const [mode, proof] of [['fast', FIX.proof], ['fast', hex(measured.fresh)], ['slow', hex(measured.slow3)], ['slow', hex(measured.slow256)], ['alone', T1_ALONE], ['alone', freshAlone]]) {
    // the packet alone is taken only with fast mode off: the switch is set for its rows (the revert below puts it back)
    if (mode === 'alone') { await S.setFastOff(true); assert.equal(await readFastOff(S.rpc, S.dual), true); }
    const data = txCall('transact', { ...fixTx, proof });
    assert.equal(proofShape(decodeTxCall(data).tx.proof).mode, mode);
    const tokens = calldataTokens(data);
    const exec = await S.exec(S.pool, data);
    const estimate = big(await S.rpc('eth_estimateGas', [{ from: S.accounts[3], to: S.pool, data }]));
    const job = relayLib.checkSubmit({ ...info, address: FIX.addresses.relayer }, { chainId: '31337', to: S.pool, data });
    assert.equal(job.mode, mode, 'the relay reads the mode off the proof');
    const sender = relayLib.limitFor(info, 'pool', 2, mode, { tokens, estimate });
    const r = await S.send(S.accounts[3], S.pool, data, { gas: sender });
    const used = big(r.gasUsed);
    assert.equal(r.status, '0x1', `${mode} lands at the sender's limit`);
    assert.equal(used, txGasUsed(tokens, exec), `${mode}: 21,000 + max(4 x tokens + execution, 10 x tokens)`);
    assert.ok(used <= sender && sender <= job.gasLimit && job.gasLimit <= quoted[mode], `${mode}: used ${used} <= sender ${sender} <= checked ${job.gasLimit} <= quoted ${quoted[mode]}`);
    rows.push({ mode, bytes: (data.length - 2) / 2, tokens, exec: String(exec), estimate: String(estimate), used: String(used), sender: String(sender), checked: String(job.gasLimit), quoted: String(quoted[mode]) });
    await S.revert(snap);
    snap = await S.snapshot();
    assert.equal(await readFastOff(S.rpc, S.dual), false, 'the switch is back');
  }
  // the BLS-only pool: the same T1 with the bare proof, for the extra DualMode costs
  const B = await startStack({ port: Number(process.env.PORT || 18631) + 1, poolAt: FIX.addresses.pool, poolVerifier: 'bls' });
  await shield(B);
  const blsExec = await B.exec(B.pool, txCall('transact', { ...fixTx, proof: FIX.bls }));
  B.stop();
  const extra = { fast: big(rows[0].exec) - blsExec, slow: big(rows[3].exec) - blsExec, alone: big(rows[4].exec) - blsExec };
  assert.equal(rows[4].mode, 'alone'); assert.equal(rows[4].bytes, rows[0].bytes - 512, 'T1 alone is T1 fast less its 512-byte BLS proof');
  assert.ok(big(rows[4].exec) < big(rows[0].exec), 'and costs less to execute: no BLS check');
  for (const m of ['fast', 'alone', 'slow']) {
    const table = BigInt(relayLib.VERIFY_EXTRA[m]), d = extra[m] > table ? extra[m] - table : table - extra[m];
    assert.ok(d * 200n <= (table < 0n ? -table : table), `VERIFY_EXTRA.${m} is ${table}, measured ${extra[m]}: update the table`);
  }
  console.log(JSON.stringify({ blsExec: String(blsExec), extra: { fast: String(extra.fast), alone: String(extra.alone), slow: String(extra.slow) }, rows }));
  ok(`gas (osaka): fast and the packet alone used = the calldata floor, slow = execution; used <= the sender's limit <= the API's check <= the quote; VERIFY_EXTRA within 0.5% of measured (fast ${extra.fast}, alone ${extra.alone}, slow ${extra.slow})`);
}
S.stop();

// ── 5. a wallet's fast withdrawal through the real relay API and sender (BLS leg a stand-in) ──
{
  const A = await startStack({ port: Number(process.env.PORT || 18631) + 2, bls: 'accept' });
  const P = { url: A.url, rpc: A.rpc, chainId: 31337n, accounts: A.accounts, pool: A.pool, escrow: null, send: (f, t, d, v = 0n) => A.send(f, t, d, { value: v }) };
  const R = await startRelay(P);
  const deployBlock = big(await A.rpc('eth_blockNumber'));
  // `oldRelayer`: the API answers a quote for the packet alone as a relayer that prices no such mode did (worker/src/pool-v2-relay.js
  // before 'alone': a 400 "mode is bls, fast or slow"); everything else is this checkout's API
  // `fastFirst`: before a submission goes to the API, the same spend in the fast form (512 zero bytes for a BLS proof, then its packet:
  // the same statement, relayer and fee) is handed to the API, and its answer kept
  let oldRelayer = false, fastFirst = null;
  const relay = makeRelay({ api: R.api, chainId: 31337, fetchImpl: async (u, i) => {
    if (oldRelayer && String(u).endsWith('/quote') && JSON.parse(i.body).mode === 'alone') {
      return new Response(JSON.stringify({ error: 'mode is bls, fast or slow' }), { status: 400, headers: { 'content-type': 'application/json' } });
    }
    if (fastFirst && String(u).endsWith('/submit')) {
      const body = JSON.parse(i.body), { fn, tx } = decodeTxCall(body.data);
      const data = txCall(fn, { ...tx, proof: fastProof(new Uint8Array(512), tx.proof.subarray(1)) });
      const r = await fetch(u, { ...i, body: JSON.stringify({ ...body, data }) });
      fastFirst.push({ status: r.status, error: (await r.json()).error, id: relayLib.jobIdOf(data), mode: relayLib.checkSubmit(R.sender.terms(), { ...body, data }).mode });
    }
    return fetch(u, i);
  } });
  let proofs = 0;
  const prove = async (input) => {
    proofs++;
    return { proof: { pi_a: ['1', '2', '1'], pi_b: [['1', '0'], ['2', '0'], ['1', '0']], pi_c: ['3', '4', '1'] }, publicSignals: [input.root, input.asset, ...input.nf, ...input.out, input.publicOut, input.extHash] };
  };
  const grinds = [];
  const w = createPoolV2Wallet({ root: new Uint8Array(32).fill(0x5a), chainId: 31337n, pool: A.pool, deployBlock, rpc: A.rpc, relay, prove, layout: 'dual', garnish, onProgress: (e) => grinds.push(e) });
  await w.sync();
  const c = w.shieldCall(ASSET.ETH, 50_000_000n, UNIT);
  await A.send(A.accounts[6], c.to, c.data, { value: c.value });
  await w.sync();
  assert.equal(w.balance(ASSET.ETH), 50_000_000n);
  const payee = '0x' + 'b0b1'.repeat(10);
  const before = { payee: big(await A.rpc('eth_getBalance', [payee, 'latest'])), relayer: big(await A.rpc('eth_getBalance', [R.relayer, 'latest'])) };
  const sent = await w.withdraw({ recipient: payee, asset: ASSET.ETH, units: 10_000_000n });
  assert.equal(proofShape(sent.tx.proof).mode, 'fast');
  const st = await sent.settled({ timeoutMs: 120_000 });
  assert.equal(st.state, 'landed', JSON.stringify(st));
  const rc = await A.rpc('eth_getTransactionReceipt', [st.txHash]);
  const txn = await A.rpc('eth_getTransactionByHash', [st.txHash]);
  const paid = big(rc.gasUsed) * big(rc.effectiveGasPrice);
  const after = { payee: big(await A.rpc('eth_getBalance', [payee, 'latest'])), relayer: big(await A.rpc('eth_getBalance', [R.relayer, 'latest'])) };
  assert.equal(after.payee - before.payee, 10_000_000n * UNIT, 'the payee got the exit');
  assert.equal(after.relayer - before.relayer, sent.fee * UNIT - paid, 'the relayer got the fee and paid the gas');
  assert.ok(sent.fee * UNIT >= paid, 'the fee covers the gas');
  assert.ok(big(rc.gasUsed) <= big(txn.gas) && big(txn.gas) * big(txn.maxFeePerGas) <= sent.fee * UNIT, 'gas limit x fee cap within the fee');
  assert.equal(proofs, 1);
  assert.ok(grinds.some((e) => e.stage === 'grind'));
  await w.sync();
  assert.equal(w.balance(ASSET.ETH), 50_000_000n - 10_000_000n - sent.fee);
  console.log(JSON.stringify({ e2e: { fee: String(sent.fee), gasUsed: String(big(rc.gasUsed)), gasLimit: String(big(txn.gas)), price: String(big(rc.effectiveGasPrice)), feeOverCost: Number(sent.fee * UNIT * 1000n / paid) / 1000 } }));
  ok('a wallet\'s fast withdrawal: quoted fast, proven with the real garnish, checked by the real API, sent by the real sender, landed; the fee covers the gas');

  // the switch, thrown the contract's own way: the BLS leg stops answering (its code swapped for one that reverts) and anyone calls tripDead
  await A.rpc('anvil_setCode', [A.bls, '0x5f5ffd']);
  await A.send(A.accounts[3], A.dual, '0x' + selector('tripDead()'), { gas: 5_000_000 });
  assert.equal(await readFastOff(A.rpc, await readVerifier(A.rpc, A.pool)), true);
  const packets = () => grinds.filter((e) => e.stage === 'prove').length;
  // a relayer that prices no spend whose packet goes alone (the stand-in above): the wallet says to use the person's own account, before
  // anything is proven
  const had = packets();
  oldRelayer = true;
  const refusal = await w.withdraw({ recipient: payee, asset: ASSET.ETH, units: 5_000_000n }).then(() => null, (e) => e);
  oldRelayer = false;
  assert.equal(refusal?.ownAccount, true, String(refusal?.message));
  assert.equal(refusal.message, "The relayer does not send this pool's spends for now. Nothing was spent. You can send this one from your own Ethereum wallet.");
  assert.equal(refusal.rejected, true); assert.equal(refusal.fastOff, true);
  assert.equal(packets(), had, 'nothing was proven for it');
  assert.equal(w.balance(ASSET.ETH), 50_000_000n - 10_000_000n - sent.fee, 'and nothing is held');
  // from the person's own account: 0x02 || a packet made here by the real garnish prover for the wallet's own statement, and no BLS proof
  const from = A.accounts[7];
  const own = await w.withdraw({ recipient: payee, asset: ASSET.ETH, units: 5_000_000n, self: { from } });
  const ownTx = decodeTxCall(own.call.data).tx;
  assert.equal(proofShape(ownTx.proof).mode, 'alone');
  assert.equal(ownTx.proof[0], 2);
  assert.equal(proofs, 1, 'no BLS proof was made for it');
  assert.equal(packets(), had + 1);
  assert.equal(own.call.to, A.pool);
  // DualMode's own word on those bytes for the spend's eight words: taken; one bit off, or the same packet under the fast tag, refused
  const words = [ownTx.root, ownTx.asset, ...ownTx.nf, ...ownTx.out, ownTx.exit + ownTx.fee, extHashOf({ chainId: 31337n, pool: A.pool, ...ownTx })];
  assert.ok(isTrue(await A.call(A.dual, verifyCall(ownTx.proof, words))), 'DualMode takes the wallet\'s packet alone');
  const bent = ownTx.proof.slice(); bent[1 + (bent.length >> 1)] ^= 1;
  assert.ok(!isTrue(await A.call(A.dual, verifyCall(bent, words))), 'one bit of it');
  assert.ok(!isTrue(await A.call(A.dual, verifyCall(fastProof(new Uint8Array(512), ownTx.proof.subarray(1)), words))), 'the fast form stays refused');
  const aloneExec = await A.exec(A.pool, own.call.data);
  const was = big(await A.rpc('eth_getBalance', [payee, 'latest']));
  const rcOwn = await A.send(from, own.call.to, own.call.data, { gas: 16_000_000 });
  assert.equal(rcOwn.status, '0x1', 'the pool takes the spend');
  const aloneTokens = calldataTokens(own.call.data), aloneFloor = 21_000n + 10n * BigInt(aloneTokens);
  assert.ok(big(rcOwn.gasUsed) >= aloneFloor && big(rcOwn.gasUsed) <= (txGasUsed(aloneTokens, aloneExec) * 103n) / 100n, `gas used ${big(rcOwn.gasUsed)}: at least the calldata floor ${aloneFloor}, about the formula's figure for the metered execution`);
  assert.equal(big(await A.rpc('eth_getBalance', [payee, 'latest'])) - was, 5_000_000n * UNIT, 'the payee got the exit');
  await w.sync();
  assert.equal(w.balance(ASSET.ETH), 50_000_000n - 10_000_000n - sent.fee - 5_000_000n, 'the notes are spent, the change is found, and no fee was paid');
  // a private transfer the same way, found by the wallet it pays
  const bob = createPoolV2Wallet({ root: new Uint8Array(32).fill(0x6b), chainId: 31337n, pool: A.pool, deployBlock, rpc: A.rpc, relay, prove, layout: 'dual', garnish });
  const pay = await w.send({ to: bob.address, asset: ASSET.ETH, units: 3_000_000n, self: { from } });
  assert.equal(proofShape(decodeTxCall(pay.call.data).tx.proof).mode, 'alone');
  const rcPay = await A.send(from, pay.call.to, pay.call.data, { gas: 16_000_000 });
  assert.equal(rcPay.status, '0x1');
  await bob.sync(); await w.sync();
  assert.equal(bob.balance(ASSET.ETH), 3_000_000n, 'the payee\'s wallet finds the note');
  assert.equal(w.balance(ASSET.ETH), 50_000_000n - 10_000_000n - sent.fee - 5_000_000n - 3_000_000n);
  assert.equal(proofs, 1, 'still the one BLS proof, the fast withdrawal\'s');
  console.log(JSON.stringify({ alone: { proofBytes: ownTx.proof.length, callBytes: (own.call.data.length - 2) / 2, tokens: calldataTokens(own.call.data), exec: String(aloneExec), gasUsed: String(big(rcOwn.gasUsed)), transferGasUsed: String(big(rcPay.gasUsed)) } }));
  ok('after tripDead: a relayer that answers "mode is ..." has the wallet say to send from your own account; a withdrawal and a transfer sent that way (0x02 || a real packet, no BLS proof) land through the real garnish runtime, DualMode and pool');

  // through this checkout's relay API and sender: quoted as the packet alone, proven here with no BLS proof, checked and simulated by the
  // API, signed and sent by the sender, landed, and the fee covers the gas. A withdrawal with change (1 note out), then a transfer (2 out)
  const kept = async (id) => R.kv.get(relayLib.jobKey('31337', id), 'json');
  const relayed = [];
  let balance = 50_000_000n - 10_000_000n - sent.fee - 5_000_000n - 3_000_000n;
  for (const [what, go] of [['withdrawal', () => w.withdraw({ recipient: payee, asset: ASSET.ETH, units: 4_000_000n })], ['transfer', () => w.send({ to: bob.address, asset: ASSET.ETH, units: 2_000_000n })]]) {
    const quoteAlone = await relay.quote({ to: A.pool, asset: ASSET.ETH, mode: 'alone', exitBytes: 0 });
    assert.equal(quoteAlone.mode, 'alone', 'this checkout\'s API quotes the mode');
    const quoteFast = await relay.quote({ to: A.pool, asset: ASSET.ETH, mode: 'fast', exitBytes: 0 });
    assert.ok(quoteAlone.fees.every((x, k) => big(x) < big(quoteFast.fees[k])), 'under the fast quote for every shape');
    const b4 = { payee: big(await A.rpc('eth_getBalance', [payee, 'latest'])), relayer: big(await A.rpc('eth_getBalance', [R.relayer, 'latest'])), packets: packets() };
    if (what === 'withdrawal') fastFirst = [];
    const s1 = await go();
    if (what === 'withdrawal') {
      // the same statement in the fast form went to the API first: it passes the relay's own checks (its fee covers a fast spend), and is
      // refused before it is kept because its simulation reverts. The relay does not read the switch: the pool's answer is what refuses it
      assert.equal(fastFirst.length, 1);
      assert.deepEqual({ status: fastFirst[0].status, error: fastFirst[0].error, mode: fastFirst[0].mode }, { status: 400, error: 'the spend would fail: InvalidProof', mode: 'fast' });
      assert.equal(await kept(fastFirst[0].id), null, 'not kept');
      fastFirst = null;
    }
    const outs = s1.tx.out.filter((x) => BigInt(x) !== 0n).length;
    assert.equal(proofShape(s1.tx.proof).mode, 'alone', `${what}: the packet alone`);
    assert.equal(hex(toBytes(s1.tx.proof)).slice(0, 4), '0x02');
    assert.equal(proofs, 1, 'no BLS proof was made for it');
    assert.equal(packets(), b4.packets + 1);
    assert.equal(s1.fee, big(quoteAlone.fees[outs]), `the fee is the alone quote's for ${outs} notes out`);
    assert.equal(s1.tx.relayer.toLowerCase(), R.relayer.toLowerCase());
    assert.equal(s1.state, 'queued', 'the API checked it, simulated it from the relayer and kept it');
    const st1 = await s1.settled({ timeoutMs: 120_000 });
    assert.equal(st1.state, 'landed', JSON.stringify(st1));
    const rec = await kept(s1.id);
    assert.equal(rec.state, 'landed'); assert.equal(rec.txHash, st1.txHash);
    const rc1 = await A.rpc('eth_getTransactionReceipt', [st1.txHash]);
    const tx1 = await A.rpc('eth_getTransactionByHash', [st1.txHash]);
    assert.equal(rc1.status, '0x1'); assert.equal(tx1.from.toLowerCase(), R.relayer.toLowerCase()); assert.equal(tx1.to.toLowerCase(), A.pool);
    assert.equal(proofShape(decodeTxCall(tx1.input).tx.proof).mode, 'alone', 'what landed is that spend');
    const paid1 = big(rc1.gasUsed) * big(rc1.effectiveGasPrice), tokens1 = calldataTokens(tx1.input);
    const after1 = { payee: big(await A.rpc('eth_getBalance', [payee, 'latest'])), relayer: big(await A.rpc('eth_getBalance', [R.relayer, 'latest'])) };
    assert.equal(after1.payee - b4.payee, what === 'withdrawal' ? 4_000_000n * UNIT : 0n, 'the payee got the exit');
    assert.equal(after1.relayer - b4.relayer, s1.fee * UNIT - paid1, 'the relayer got the fee and paid the gas');
    assert.ok(s1.fee * UNIT >= paid1, 'the fee covers the gas');
    assert.ok(big(rc1.gasUsed) <= big(tx1.gas) && big(tx1.gas) * big(tx1.maxFeePerGas) <= s1.fee * UNIT, 'gas limit x fee cap within the fee');
    assert.equal(big(tx1.gas), big(rec.gasLimit));
    assert.ok(big(tx1.gas) <= relayLib.limitFor(R.sender.terms(), 'pool', outs, 'alone', { tokens: tokens1 }) && big(tx1.gas) <= relayLib.limitFor(R.sender.terms(), 'pool', outs, 'alone'), 'the sender\'s limit is within the API\'s check and the quote');
    assert.ok(big(rc1.gasUsed) >= 21_000n + 10n * BigInt(tokens1), 'at least the calldata floor');
    await w.sync();
    balance -= (what === 'withdrawal' ? 4_000_000n : 2_000_000n) + s1.fee;
    assert.equal(w.balance(ASSET.ETH), balance, 'the notes are spent, the change is found, and the fee was paid');
    relayed.push({ what, outs, fee: String(s1.fee), quoteFast: quoteFast.fees[outs], callBytes: (tx1.input.length - 2) / 2, tokens: tokens1, gasUsed: String(big(rc1.gasUsed)), gasLimit: String(big(tx1.gas)), price: String(big(rc1.effectiveGasPrice)), feeOverCost: Number(s1.fee * UNIT * 1000n / paid1) / 1000 });
  }
  await bob.sync();
  assert.equal(bob.balance(ASSET.ETH), 3_000_000n + 2_000_000n, 'the payee\'s wallet finds the relayed note too');
  assert.equal(proofs, 1, 'still the one BLS proof, the fast withdrawal\'s');
  console.log(JSON.stringify({ aloneRelayed: relayed }));
  R.stop(); A.stop();
  ok('after tripDead, through this checkout\'s relay API and sender: a withdrawal and a transfer are quoted as the packet alone, proven with no BLS proof, checked and simulated by the API, sent by the sender and land; each fee covers its gas; the same withdrawal in the fast form, handed to the API first, is refused before it is kept (its simulation reverts InvalidProof)');
}

garnish.close();
console.log(`pool-v2 dualmode anvil: ${n} checks passed`);
process.exit(0);
