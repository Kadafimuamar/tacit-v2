// A spend's memo entropy names the whole spend, the other output included (dapp/pool-v2/spend.js memoEntropy). Before, an output's entropy
// named its own value and recipient and every public field, and nothing of the other output: two spends of the same notes that paid
// different people the same amount, for the same fee, sealed the same change memo (the same ephemeral key, the same ML-KEM randomness,
// the same pad) and so made the same change note. Only one of two such spends lands, and a wallet makes the second only after the first
// was refused or given up; what the shared bytes gave away is that the two were the same wallet's spend of the same notes for the same
// change, to anyone shown both (a relayer). What is checked here:
//   - two such spends share no memo bytes and no output now, and the same spend rebuilt is still the same bytes;
//   - the entropy's layout, against Node's HMAC: the earlier preimage, then one byte for whether there is another output, its value and
//     the hash of its recipient's keys;
//   - the entropy is never needed again: a note whose memo was sealed with the earlier derivation, or with any 32 bytes at all, is found
//     by a wallet that has the root and the chain alone, and is spent (memo.js open and the scan read the memo with the recipient's keys).
//   node tests/wallet-audit/memo-entropy.test.mjs
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { bytesToHex as hex, hexToBytes } from '../../dapp/vendor/tacit-deps.min.js';
import { poolKeys } from '../../dapp/pool-v2/keys.js';
import { createPoolV2Wallet } from '../../dapp/pool-v2/wallet.js';
import { decodeTxCall } from '../../dapp/pool-v2/abi.js';
import { leafOf, innerOf } from '../../dapp/pool-v2/model.js';
import { seal, open } from '../../dapp/pool-v2/memo.js';
import { memoEntropy } from '../../dapp/pool-v2/spend.js';
import { fakeChain, stubProve, stubRelay, RELAYER, ETH, w32, t, done } from './harness.mjs';

const CHAIN = 11155111n, POOL = '0x' + '79'.repeat(20), ROOT = new Uint8Array(32).fill(5), ZERO = '0x' + '00'.repeat(20);
const at = { chainId: CHAIN, pool: POOL };
const keys = poolKeys(ROOT, at), bob = poolKeys(new Uint8Array(32).fill(9), at), carol = poolKeys(new Uint8Array(32).fill(10), at);
const asTo = (k) => ({ npk: k.npk, scan: k.scan, ek: k.ek });

/** The wallet with one note of 700 units among other people's leaves; every relayer quote is 10 units. */
function world() {
  const chain = fakeChain();
  for (let i = 0; i < 3; i++) chain.shield(4n, 11n + BigInt(i), bob.depositInner(i));
  chain.shield(5n, 700n, keys.depositInner(0));
  chain.head = 8n;
  const relay = stubRelay({ fee: 10n });
  const w = createPoolV2Wallet({ root: ROOT, ...at, deployBlock: 3n, rpc: chain.rpc, relay, relayers: [RELAYER], layout: 'bls', prove: stubProve });
  return { chain, relay, w };
}
/** What a send of 300 units to `to` puts on the wire: the call, its two outputs, and which of them is the wallet's change. */
async function sendTo(to, units = 300n) {
  const x = world();
  await x.w.send({ to: to.address, asset: ETH, units });
  const data = x.relay.sent[0].data, { tx } = decodeTxCall(data);
  const memos = [tx.memo0, tx.memo1], mine = memos.findIndex((m) => open(keys, m));
  assert.ok(mine >= 0, 'one output is the change');
  return { data, tx, change: { memo: memos[mine], out: tx.out[mine] }, paid: { memo: memos[1 - mine], out: tx.out[1 - mine] } };
}

await t('two spends of the same notes that pay different people the same amount share no memo and no output', async () => {
  const b = await sendTo(bob), c = await sendTo(carol);
  // the same notes, the same fee, the same amount, the same change: every public field of the two spends but the outputs is equal
  assert.deepEqual(b.tx.nf, c.tx.nf); assert.equal(b.tx.fee, c.tx.fee); assert.equal(b.tx.exit, c.tx.exit); assert.equal(b.tx.relayer, c.tx.relayer);
  assert.equal(open(keys, b.change.memo).value, 390n); assert.equal(open(keys, c.change.memo).value, 390n);
  assert.equal(open(bob, b.paid.memo).value, 300n); assert.equal(open(carol, c.paid.memo).value, 300n);
  // the change: another note and another memo, down to its first bytes (the ML-KEM ciphertext) and its last (the tag)
  assert.notEqual(b.change.out, c.change.out, 'the change note is not the same note');
  assert.notEqual(hex(b.change.memo), hex(c.change.memo));
  assert.notEqual(hex(b.change.memo.slice(0, 32)), hex(c.change.memo.slice(0, 32)));
  assert.notEqual(hex(b.change.memo.slice(-16)), hex(c.change.memo.slice(-16)));
  // and no 32-byte stretch of one change memo is in the other at the same place
  let same = 0;
  for (let i = 0; i + 32 <= b.change.memo.length; i += 32) if (hex(b.change.memo.slice(i, i + 32)) === hex(c.change.memo.slice(i, i + 32))) same++;
  assert.equal(same, 0);
  assert.notEqual(b.paid.out, c.paid.out);
});

await t('the same spend rebuilt is the same bytes', async () => {
  const one = await sendTo(bob), two = await sendTo(bob);
  assert.equal(one.data, two.data);
  // another amount to the same person is another spend
  assert.notEqual(hex((await sendTo(bob, 301n)).paid.memo), hex(one.paid.memo));
});

// HMAC-SHA256 and the layout, written out with Node's crypto
const hm = (k, ...parts) => { const h = createHmac('sha256', k); for (const p of parts) h.update(p); return new Uint8Array(h.digest()); };
const sha = (...parts) => { const h = createHash('sha256'); for (const p of parts) h.update(p); return new Uint8Array(h.digest()); };
const word = (x) => hexToBytes(w32(x)), a20 = (a) => hexToBytes(a.slice(2).toLowerCase());
const spendKey = hm(hm(ROOT, 'tacit-v2-seed'), 'tacit-pool-v2-spend-rand');
const toHash = (to) => sha(word(to.npk), to.scan, to.ek);
/** The preimage before the change: everything of the spend but its other output. */
const earlier = (x) => [word(x.nf[0]), word(x.nf[1]), Uint8Array.of(x.slot), word(x.asset), word(x.v), toHash(x.to), word(x.chainId), a20(x.pool),
  word(x.exit), word(x.fee), a20(x.recipient), a20(x.relayer), a20(x.caller), sha(x.exitData)];
const BASE = { nf: [11n, 0n], slot: 1, asset: ETH, v: 390n, to: asTo(keys), chainId: CHAIN, pool: POOL, exit: 0n, fee: 10n, recipient: ZERO, relayer: RELAYER, caller: ZERO, exitData: new Uint8Array() };

await t("the entropy's layout: the earlier preimage, then whether there is another output, its value and its recipient", async () => {
  assert.equal(hex(keys.spend), hex(spendKey));
  const other = { v: 300n, to: asTo(bob) };
  const want = hm(spendKey, 'tacit-pool-v2-memo', ...earlier(BASE), Uint8Array.of(1), word(other.v), toHash(other.to));
  assert.equal(hex(memoEntropy(keys, { ...BASE, other })), hex(want));
  // a spend with one output: a zero byte and 64 zero bytes close the list
  const lone = hm(spendKey, 'tacit-pool-v2-memo', ...earlier(BASE), Uint8Array.of(0), new Uint8Array(64));
  assert.equal(hex(memoEntropy(keys, { ...BASE, other: null })), hex(lone));
  assert.equal(hex(memoEntropy(keys, BASE)), hex(lone), 'no other output named is none');
  // each part of the other output changes it, and none of these is the earlier derivation's entropy
  const before = hex(hm(spendKey, 'tacit-pool-v2-memo', ...earlier(BASE)));
  const all = [want, lone, memoEntropy(keys, { ...BASE, other: { v: 301n, to: asTo(bob) } }), memoEntropy(keys, { ...BASE, other: { v: 300n, to: asTo(carol) } }),
    memoEntropy(keys, { ...BASE, other: { v: 0n, to: asTo(bob) } })].map((e) => hex(e));
  assert.equal(new Set([...all, before]).size, 6);
  // an output of value zero to somebody is not "no output": the first byte tells them apart
  assert.notEqual(all[4], all[1]);
});

await t('the entropy is never needed again: a note sealed with the earlier derivation, or with any 32 bytes, is found from the root alone and spent', async () => {
  const sealedWith = { 'the earlier derivation': hm(spendKey, 'tacit-pool-v2-memo', ...earlier({ ...BASE, v: 123n })), 'random bytes': new Uint8Array(randomBytes(32)),
    "this code's derivation": memoEntropy(keys, { ...BASE, v: 123n, other: { v: 300n, to: asTo(bob) } }) };
  for (const [what, entropy] of Object.entries(sealedWith)) {
    // a pool whose only note of the wallet's came with that memo (a change note, or a payment from someone)
    const chain = fakeChain();
    for (let i = 0; i < 3; i++) chain.shield(4n, 11n + BigInt(i), bob.depositInner(i));
    const { memo, s } = seal(asTo(keys), 123n, entropy);
    chain.transact(6n, { nf: [0xabcdn, 0n], out: [leafOf(ETH, 123n, innerOf(keys.npk, keys.memoRho(s))), 0n], memo0: memo });
    chain.head = 8n;
    // another device: the root, the chain, nothing kept
    const relay = stubRelay({ fee: 10n }), inputs = [];
    const fresh = createPoolV2Wallet({ root: ROOT, ...at, deployBlock: 3n, rpc: chain.rpc, relay, relayers: [RELAYER], layout: 'bls', prove: async (i) => { inputs.push(i); return stubProve(i); } });
    await fresh.sync();
    assert.deepEqual(fresh.notes(ETH).map((n) => [n.v, n.how]), [[123n, 'memo']], what);
    const sent = await fresh.withdraw({ recipient: '0x' + '31'.repeat(20), asset: ETH, units: 100n });
    assert.equal(sent.state, 'queued', what);
    assert.equal(BigInt(inputs[0].inV[0]), 123n, 'the note is the spend\'s input');
    assert.equal(decodeTxCall(relay.sent[0].data).tx.root, chain.rootAt(8n));
  }
});

done('wallet-audit/memo-entropy');
