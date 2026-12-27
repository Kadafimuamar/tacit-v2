// Fast mode switched off. DualMode's switch (`fastOff`, thrown by anyone through `tripDead` once the BLS verifier has stopped working, and
// never turned back) changes what the pool takes: `if (mode == FAST) return !fastOff && _fast(...)` and `if (mode == ALONE) return fastOff
// && _garnish(proof[1:], pub)` (contracts/poolv2/src/DualMode.sol verifyProof). Every spend reaches that one check (ShieldedPoolV2._spend;
// the routers hand the Transaction on to the pool's `transact` and read nothing of its proof). So from the switch on, the wallet's spends
// carry 0x02 || the packet its device makes, with no BLS proof and no batch.
//
// What is checked here, with no chain and no proof (a prover that proves nothing and a garnish prover that hands back fixed bytes, so all
// up to the proofs is the wallet's real code): which form the wallet picks for what the node says of the switch, the bytes it sends, what
// it does when the switch is thrown between its steps, that this checkout's relayer (worker/src/pool-v2-relay.js quoteOf and checkSubmit
// behind dapp/pool-v2/relay.js) quotes and keeps a packet sent alone and prices it by its own bytes, and what the wallet tells the person
// when a relayer sends no such spend (one still on the code that answered "mode is bls, fast or slow": a stand-in). The contracts
// themselves take these bytes, and the real API and sender carry them, in tests/pool-v2-dualmode-anvil.test.mjs.
//   node tests/wallet-audit/fast-off.test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { poolKeys } from '../../dapp/pool-v2/keys.js';
import { createPoolV2Wallet } from '../../dapp/pool-v2/wallet.js';
import { decodeTxCall, exitData as exitDataOf, selector, txCall, VIEW, SEL } from '../../dapp/pool-v2/abi.js';
import { proofShape, aloneProof, fastProof, SEL as DSEL } from '../../dapp/pool-v2/dualmode.js';
import { makeRelay } from '../../dapp/pool-v2/relay.js';
import * as E from '../../dapp/pool-v2/btc-envelopes.js';
import * as server from '../../worker/src/pool-v2-relay.js';
import { keccak_256, bytesToHex } from '../../dapp/vendor/tacit-deps.min.js';
import { fakeChain, stubProve, RELAYER, ETH, w32, t, done } from './harness.mjs';

const CHAIN = 11155111n, POOL = '0x' + '79'.repeat(20), DUAL = '0x' + '4d'.repeat(20), ROOT = new Uint8Array(32).fill(5);
const TO = '0x' + '31'.repeat(20), OWN = '0x' + '77'.repeat(20), ESCROW = '0x' + '46'.repeat(20), GATE = '0x' + '9a'.repeat(20), ADAPTER = '0x' + '90'.repeat(20);
const keys = poolKeys(ROOT, { chainId: CHAIN, pool: POOL });
const payeeRoot = new Uint8Array(32).fill(8), payee = poolKeys(payeeRoot, { chainId: CHAIN, pool: POOL });
const hex = (b) => '0x' + bytesToHex(b);
const PACKET = new Uint8Array(2048).map((_, i) => (i * 7 + 3) % 256);
const ALONE = hex(aloneProof(PACKET));
// the packet DualMode.t.sol's own test takes alone: its fixture (512 bytes of BLS proof, then the packet)
const REAL = new Uint8Array(readFileSync(new URL('../../contracts/poolv2/test/fixtures/garnish/fast-0.bin', import.meta.url))).subarray(512);

/**
 * A pool behind DualMode as a node shows it. `sw.off` is the switch: true or false, or a function of the read's number (from 1) for a
 * switch thrown between two of the wallet's reads. `sw.reads` counts the reads of it, and `sw.more` holds a test's other answers.
 */
function dualChain(off = false) {
  const chain = fakeChain(), sw = { off, reads: 0, more: new Map() };
  const VER = `${POOL}:${DSEL.verifier}`, OFF = `${DUAL}:${DSEL.fastOff}`;
  chain.views = { get: (k) => {
    if (k === VER) return '0'.repeat(24) + DUAL.slice(2);
    if (k === OFF) { sw.reads++; const on = typeof sw.off === 'function' ? sw.off(sw.reads) : sw.off; return typeof on === 'string' ? on : w32(on ? 1n : 0n); }
    return sw.more.get(k) ?? null;
  } };
  return { chain, sw };
}
/** A relayer that takes the proof modes in `modes` and refuses any other as an API without that mode does (a 400 naming the modes it has: relay.js marks it `rejected`). */
function relayOf({ fee = 10n, modes = ['fast', 'alone'], fate = () => ({ state: 'landed' }) } = {}) {
  const no = () => Object.assign(new Error('mode is bls, fast or slow'), { status: 400, rejected: true });
  const r = {
    asked: [], sent: [],
    quote: async (x) => { r.asked.push(x); if (x.mode && !modes.includes(x.mode)) throw no(); return { relayer: RELAYER, fee: String(fee), fees: [fee, fee, fee].map(String), until: Date.now() + 60e3 }; },
    submit: async (x) => { if (!modes.includes(proofShape(decodeTxCall(x.data).tx.proof)?.mode)) throw no(); r.sent.push(x); return { id: '0x0' + r.sent.length, state: 'queued' }; },
    wait: async (id) => ({ id, ...fate(Number(id)) }),
  };
  return r;
}
const txs = (relay) => relay.sent.map((s) => decodeTxCall(s.data));
/** A wallet of that pool (the default layout, 'dual') holding `notes`, with its proofs counted: `n.bls` BLS proofs, `n.packets` packets, `n.asked` confirmations. */
async function walletOn({ chain, relay, notes = [1000n], packet = PACKET, more = {} }) {
  notes.forEach((v, i) => chain.shield(5n + BigInt(i), v, keys.depositInner(i)));
  chain.head = 10n;
  const n = { bls: 0, packets: 0, asked: [] };
  const w = createPoolV2Wallet({ root: ROOT, chainId: CHAIN, pool: POOL, deployBlock: 3n, rpc: chain.rpc, relay, relayers: [RELAYER],
    prove: async (i) => { n.bls++; return stubProve(i); }, garnish: { prove: async () => { n.packets++; return packet; } },
    confirm: async (x) => { n.asked.push(x); return true; }, ...more });
  await w.sync();
  return { w, n };
}

await t('fast mode on: the wallet reads the switch, asks for a fast quote and sends 0x00 || BLS || packet', async () => {
  const { chain, sw } = dualChain(false), relay = relayOf();
  const { w, n } = await walletOn({ chain, relay });
  const sent = await w.send({ to: payee.address, asset: ETH, units: 500n });
  assert.deepEqual(relay.asked, [{ to: POOL, asset: ETH, mode: 'fast', exitBytes: 0 }]);
  const shape = proofShape(sent.tx.proof);
  assert.equal(shape.mode, 'fast'); assert.equal(hex(shape.packet), hex(PACKET));
  assert.deepEqual([n.bls, n.packets, n.asked.length], [1, 1, 1]);
  assert.equal(sw.reads, 3, 'the switch read before the quote, and by the builder before and after the proof');
  const st = await sent.settled();
  assert.equal(st.state, 'landed'); assert.ok(!('fastOff' in st));
  // from the person's own account: the same form, and no relayer asked
  const { chain: c2 } = dualChain(false), r2 = relayOf();
  const own = await walletOn({ chain: c2, relay: r2 });
  const mine = await own.w.withdraw({ recipient: TO, asset: ETH, units: 500n, self: { from: OWN } });
  assert.equal(proofShape(decodeTxCall(mine.call.data).tx.proof).mode, 'fast');
  assert.equal(r2.asked.length + r2.sent.length, 0);
});

await t('the switch thrown: a transfer and a withdrawal carry the packet alone (0x02 || packet), quoted as such, and no BLS proof is made', async () => {
  const { chain, sw } = dualChain(true), relay = relayOf();
  const { w, n } = await walletOn({ chain, relay, notes: [1000n, 700n] });
  const a = await w.send({ to: payee.address, asset: ETH, units: 500n });
  assert.deepEqual(relay.asked[0], { to: POOL, asset: ETH, mode: 'alone', exitBytes: 0 });
  assert.equal(a.tx.proof, ALONE, 'the tag byte 0x02, then the packet and nothing else');
  assert.equal(proofShape(a.tx.proof).mode, 'alone');
  assert.equal(sw.reads, 2, 'the switch read before the quote and by the builder before the packet is made');
  assert.deepEqual([n.bls, n.packets], [0, 1]);
  assert.deepEqual({ fee: n.asked[0].fee, relayer: n.asked[0].relayer, amount: n.asked[0].amount, payee: n.asked[0].payee }, { fee: 10n, relayer: RELAYER, amount: 500n, payee: payee.address }, 'the person is shown the same as for a fast spend');
  const b = await w.withdraw({ recipient: TO, asset: ETH, units: 300n });
  assert.equal(b.tx.proof, ALONE); assert.equal(relay.asked[1].mode, 'alone');
  const [ta, tb] = txs(relay);
  assert.equal(ta.fn, 'transact'); assert.equal(tb.fn, 'transact');
  assert.equal(hex(ta.tx.proof), ALONE, 'what the relayer is handed is that proof');
  assert.equal(tb.tx.recipient, TO); assert.equal(tb.tx.exit, 300n); assert.equal(tb.tx.fee, 10n); assert.equal(tb.tx.relayer.toLowerCase(), RELAYER.toLowerCase());
  assert.equal(n.bls, 0, 'no BLS proof for either');
  // both land, and the wallet and the payee find their notes: nothing else of the spend changed
  assert.equal((await a.settled()).state, 'landed'); assert.equal((await b.settled()).state, 'landed');
  chain.transact(11n, ta.tx); chain.transact(12n, tb.tx); chain.head = 13n;
  await w.sync();
  assert.equal(w.balance(ETH), 1700n - 500n - 10n - 300n - 10n);
  const p = createPoolV2Wallet({ root: payeeRoot, chainId: CHAIN, pool: POOL, deployBlock: 3n, rpc: chain.rpc, relay: {}, prove: stubProve, layout: 'bls' });
  await p.sync();
  assert.equal(p.balance(ETH), 500n);
});

await t('the switch thrown: an escrow lock, a redeem and a cross-out go the same way through their contracts, with their exit data priced', async () => {
  const { chain, sw } = dualChain(true), relay = relayOf();
  const { w, n } = await walletOn({ chain, relay, notes: [1000n, 1000n, 1000n] });
  // SwapEscrow.lock: the terms, refunding to a deposit of this wallet's
  const NO_MEMO = BigInt(hex(keccak_256(new Uint8Array())));
  const terms = exitDataOf.escrowLock({ asset: ETH, units: 400n, hashlock: 5n, deadline: BigInt(Math.floor(Date.now() / 1000) + 3600), claimInner: 777n, claimMemoHash: NO_MEMO,
    claimFallback: '0x' + '11'.repeat(20), refundInner: w.reserveInner().inner, refundMemoHash: NO_MEMO, refundFallback: '0x' + '22'.repeat(20) });
  await w.exitTo({ router: ESCROW, fn: 'lock', asset: ETH, units: 400n, exitData: terms });
  // TaxisAdapter.redeem: its data as given
  await w.exitTo({ router: ADAPTER, fn: 'redeem', asset: ETH, units: 400n, exitData: new Uint8Array(160).fill(1) });
  // BridgeGate.crossOut: the reads a cross-out makes first (tests/wallet-audit/exit-data.test.mjs), answered as a gate that takes it
  const RELAY = '0x' + '4e'.repeat(20), LAST = '5a'.repeat(32), id = bytesToHex(E.gateBridgeId(CHAIN, GATE, '0x' + '00'.repeat(20)));
  sw.more.set(`${POOL}:${SEL.tokenOf}${w32(ETH)}`, w32(0n));
  sw.more.set(`${GATE}:${VIEW.bridgeIdFor}${w32(0n)}`, id);
  sw.more.set(`${GATE}:${VIEW.headerRelay}`, w32(BigInt(RELAY)));
  sw.more.set(`${GATE}:${VIEW.lastReflectionBlockHash}`, LAST);
  sw.more.set(`${RELAY}:${VIEW.canonicalSince}${LAST}`, w32(12345n));
  const none = new Uint8Array();
  const probe = txCall('crossOut', { root: 0n, asset: 0n, nf: [0n, 0n], out: [0n, 0n], recipient: GATE, exit: 0n, relayer: '0x' + '00'.repeat(20), fee: 0n, caller: GATE, proof: none, memo0: none, memo1: none, exitData: none }).slice(2);
  sw.more.set(`${GATE}:${probe}`, { revert: '0x' + selector('ZeroUnits()') });
  await w.crossOut({ gate: GATE, units: 400n }); // to the wallet's own Bitcoin key at the gate (keys.js bitcoinNotePriv)
  const [lock, redeem, cross] = txs(relay);
  assert.deepEqual([lock.fn, redeem.fn, cross.fn], ['lock', 'redeem', 'crossOut']);
  for (const [c, to] of [[lock, ESCROW], [redeem, ADAPTER], [cross, GATE]]) {
    assert.equal(hex(c.tx.proof), ALONE, `${c.fn}: the packet alone`);
    assert.equal(c.tx.recipient, to); assert.equal(c.tx.caller, to); assert.equal(c.tx.exit, 400n);
  }
  assert.deepEqual(relay.asked.map((q) => [q.to, q.mode, q.exitBytes]), [[ESCROW, 'alone', 416], [ADAPTER, 'alone', 160], [GATE, 'alone', 32]]);
  assert.deepEqual([n.bls, n.packets], [0, 3]);
});

await t('the switch thrown: a spend from the person\'s own account carries the packet alone and asks no relayer', async () => {
  const { chain } = dualChain(true), relay = relayOf({ modes: [] }); // a relayer that would refuse everything is never asked
  const { w, n } = await walletOn({ chain, relay, packet: REAL });
  const r = await w.withdraw({ recipient: TO, asset: ETH, units: 500n, self: { from: OWN } });
  assert.equal(r.self, true); assert.equal(r.fee, 0n); assert.equal(r.call.to, POOL);
  const { fn, tx } = decodeTxCall(r.call.data);
  assert.equal(fn, 'transact');
  // DualMode.t.sol test_thePacketAloneIsTakenOnlyOnceFastIsOff: `bytes.concat(hex"02", _tail(proof, 512))` over the same fixture file
  assert.equal(hex(tx.proof), '0x02' + bytesToHex(REAL), 'byte for byte what the contract\'s own test hands DualMode');
  assert.equal(tx.proof.length, 1 + 120_044);
  assert.equal(tx.relayer, OWN); assert.equal(tx.fee, 0n); assert.equal(tx.recipient, TO); assert.equal(tx.exit, 500n);
  assert.deepEqual([n.bls, n.packets, n.asked.length], [0, 1, 1]);
  assert.equal(n.asked[0].self, true);
  assert.equal(relay.asked.length, 0);
  // a transfer the same way
  const { chain: c2 } = dualChain(true), own = await walletOn({ chain: c2, relay });
  const s = await own.w.send({ to: payee.address, asset: ETH, units: 500n, self: { from: OWN } });
  assert.equal(hex(decodeTxCall(s.call.data).tx.proof), ALONE);
  assert.equal(relay.asked.length, 0);
});

await t('thrown between the quote and the proof: the spend the person agreed to is proven with its packet alone and sent, without asking again', async () => {
  // read 1 is the wallet's before the quote (fast mode on); read 2 the builder's before it proves (thrown): no BLS proof is made
  const { chain, sw } = dualChain((read) => read >= 2), relay = relayOf({ fee: 12n });
  const { w, n } = await walletOn({ chain, relay });
  const sent = await w.send({ to: payee.address, asset: ETH, units: 500n });
  assert.equal(relay.asked.length, 1); assert.equal(relay.asked[0].mode, 'fast', 'quoted as the fast spend it then was');
  assert.equal(sent.tx.proof, ALONE);
  assert.equal(sent.fee, 12n); assert.equal(sent.tx.relayer, RELAYER); assert.equal(sent.tx.fee, 12n);
  assert.deepEqual([n.bls, n.packets, n.asked.length], [0, 1, 1], 'asked once, proven once');
  assert.equal(sw.reads, 3);
  assert.equal(relay.sent.length, 1);
  // thrown while the fast proof was being made (read 3, the builder's after the proof): that proof is not handed on
  const late = dualChain((read) => read >= 3), r2 = relayOf();
  const x = await walletOn({ chain: late.chain, relay: r2 });
  const again = await x.w.withdraw({ recipient: TO, asset: ETH, units: 500n });
  assert.equal(again.tx.proof, ALONE);
  assert.deepEqual([x.n.bls, x.n.packets, x.n.asked.length], [1, 2, 1], 'the BLS proof was made and dropped; the packet is made again for the same spend');
  assert.deepEqual(txs(r2).map((c) => proofShape(c.tx.proof).mode), ['alone'], 'nothing fast left this wallet');
  assert.equal(again.tx.exit, 500n); assert.equal(again.tx.recipient, TO);
  // the same from the person's own account
  const mid = dualChain((read) => read >= 2), y = await walletOn({ chain: mid.chain, relay: relayOf({ modes: [] }) });
  const own = await y.w.send({ to: payee.address, asset: ETH, units: 500n, self: { from: OWN } });
  assert.equal(hex(decodeTxCall(own.call.data).tx.proof), ALONE);
  assert.deepEqual([y.n.bls, y.n.packets, y.n.asked.length], [0, 1, 1]);
});

await t('a fast spend the relayer would not send once the switch was thrown: settled() says why, and the next try goes alone with the same note', async () => {
  const { chain, sw } = dualChain(false);
  const relay = relayOf({ fate: (job) => (job === 1 ? { state: 'refused', error: 'the spend would fail: InvalidProof()' } : { state: 'landed' }) });
  const { w, n } = await walletOn({ chain, relay, notes: [1000n, 400n] });
  const first = await w.send({ to: payee.address, asset: ETH, units: 500n });
  assert.equal(proofShape(first.tx.proof).mode, 'fast');
  sw.off = true; // tripDead, while the relayer held the spend
  const st = await first.settled();
  assert.equal(st.state, 'refused'); assert.equal(st.fastOff, true, 'the host is told the switch is why');
  assert.equal(w.balance(ETH), 1400n, 'its notes are free again');
  const second = await w.send({ to: payee.address, asset: ETH, units: 500n }); // the person sends it again, as the card says
  assert.equal(relay.asked[1].mode, 'alone');
  assert.equal(second.tx.proof, ALONE);
  assert.deepEqual([n.bls, n.packets], [1, 2], 'no second BLS proof');
  const [a, b] = txs(relay);
  assert.ok(b.tx.nf.includes(a.tx.nf[0]), 'it spends the note the fast spend named, so the two could never both land');
  assert.equal((await second.settled()).state, 'landed');
  chain.transact(11n, b.tx); chain.head = 12n;
  await w.sync();
  assert.equal(w.balance(ETH), 1400n - 500n - 10n);
  const p = createPoolV2Wallet({ root: payeeRoot, chainId: CHAIN, pool: POOL, deployBlock: 3n, rpc: chain.rpc, relay: {}, prove: stubProve, layout: 'bls' });
  await p.sync();
  assert.equal(p.balance(ETH), 500n, 'the payee is paid once');
});

await t('a refusal with the switch not thrown, or a switch that cannot be read, is reported as it was', async () => {
  const { chain, sw } = dualChain(false);
  const relay = relayOf({ fate: () => ({ state: 'refused', error: 'the fee no longer covers the gas' }) });
  const { w } = await walletOn({ chain, relay, notes: [1000n, 1000n] });
  const one = await w.send({ to: payee.address, asset: ETH, units: 500n });
  const st = await one.settled();
  assert.equal(st.state, 'refused'); assert.ok(!('fastOff' in st));
  const two = await w.withdraw({ recipient: TO, asset: ETH, units: 100n });
  sw.off = ''; // a node that answers nothing for the read
  const st2 = await two.settled();
  assert.equal(st2.state, 'refused'); assert.ok(!('fastOff' in st2), 'no answer is not "thrown"');
});

await t('a fast spend the chain reverted because the switch was thrown: the relayer holds its notes, and the person\'s own account sends it alone', async () => {
  const { chain, sw } = dualChain(false);
  const relay = relayOf({ fate: () => ({ state: 'failed', error: 'reverted on chain' }) });
  const { w, n } = await walletOn({ chain, relay });
  const first = await w.withdraw({ recipient: TO, asset: ETH, units: 500n });
  sw.off = true;
  const st = await first.settled();
  assert.equal(st.state, 'failed'); assert.equal(st.fastOff, true);
  assert.equal(w.balance(ETH), 0n, 'held, as for any spend the chain reverted (the relayer sends none of these notes for a week)');
  await assert.rejects(w.withdraw({ recipient: TO, asset: ETH, units: 500n }), (e) => e.heldUntil > Date.now() && /from your own wallet/.test(e.message));
  const own = await w.withdraw({ recipient: TO, asset: ETH, units: 500n, self: { from: OWN } });
  const tx = decodeTxCall(own.call.data).tx;
  assert.equal(hex(tx.proof), ALONE);
  assert.equal(tx.nf[0], txs(relay)[0].tx.nf[0], 'the same note: only one of the two can land');
  assert.deepEqual([n.bls, n.packets], [1, 2]);
});

/**
 * The relay API as worker/src/index.js serves it (quoteOf and checkSubmit of this checkout, a RelayError as its status and { error }), behind
 * dapp/pool-v2/relay.js. `old`: it answers a packet sent alone as that code did before it priced the mode: a 400 "mode is bls, fast or
 * slow", at the quote (modeOf) and at the submission (limitFor).
 */
function apiOf({ old = false } = {}) {
  const info = { chainId: String(CHAIN), address: RELAYER, contracts: { pool: POOL }, assets: { [String(ETH)]: { weiPerUnit: '10000000000' } },
    gasPriceWei: '3000000000', needPriceWei: '2000000000', maxFeeWei: '4000000000', tip: '1000000000' };
  const kept = [], answers = [];
  const refuse = () => { throw new server.RelayError(400, 'mode is bls, fast or slow'); };
  const fetchImpl = async (url, init) => {
    const answer = (status, body) => { answers.push([new URL(url).pathname, status, body.error ?? null]); return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }); };
    try {
      const body = JSON.parse(init.body);
      if (url.endsWith('/quote')) { if (old && body.mode === 'alone') refuse(); return answer(200, server.quoteOf(info, body)); }
      if (old && proofShape(decodeTxCall(body.data).tx.proof)?.mode === 'alone') refuse();
      const job = server.checkSubmit(info, body);
      kept.push(job);
      return answer(200, { id: job.id, state: 'queued' });
    } catch (e) { return answer(e.status || 500, { error: String(e.message) }); }
  };
  return { info, kept, answers, relay: makeRelay({ api: 'https://relay.invalid', chainId: Number(CHAIN), fetchImpl }) };
}
const UNITS = 100_000_000n; // 1 ETH: a real quote is a few million units

await t('this checkout\'s relayer takes the packet alone: quoted as alone, kept as alone, and priced by the proof\'s own bytes whatever it was quoted as', async () => {
  const { info, kept, answers, relay } = apiOf();
  const quote = (mode) => server.quoteOf(info, { to: POOL, asset: String(ETH), mode, exitBytes: 0 });
  const paysOwnGas = (job) => BigInt(job.fee) * 10n ** 10n >= job.gasLimit * BigInt(info.needPriceWei);
  // fast mode on: this relayer quotes the wallet's fast spend and keeps it
  const on = dualChain(false), a = await walletOn({ chain: on.chain, relay, notes: [UNITS] });
  const fast = await a.w.withdraw({ recipient: TO, asset: ETH, units: 1000n });
  assert.equal(kept.length, 1); assert.equal(kept[0].mode, 'fast');
  assert.equal(fast.fee, BigInt(quote('fast').fees[1]));
  // the switch thrown: it quotes the packet alone, the wallet proves it with no BLS proof, and the relayer keeps it as what its bytes are
  const off = dualChain(true), b = await walletOn({ chain: off.chain, relay, notes: [UNITS] });
  const lone = await b.w.withdraw({ recipient: TO, asset: ETH, units: 1000n });
  assert.deepEqual(answers.slice(-2), [['/pool-v2/relay/quote', 200, null], ['/pool-v2/relay/submit', 200, null]]);
  assert.equal(lone.tx.proof, ALONE);
  assert.deepEqual([b.n.bls, b.n.packets, b.n.asked.length], [0, 1, 1], 'no BLS proof; the person is asked once');
  assert.equal(lone.fee, BigInt(quote('alone').fees[1]), 'the fee is the alone quote\'s for one note out');
  assert.equal(b.n.asked[0].fee, lone.fee); assert.equal(b.n.asked[0].relayer, RELAYER);
  assert.ok(lone.fee < fast.fee, 'under the fast spend\'s: 512 bytes fewer and no BLS check');
  assert.equal(kept.length, 2); assert.equal(kept[1].mode, 'alone'); assert.equal(kept[1].outs, 1);
  assert.equal(kept[1].gasLimit, server.limitFor(info, 'pool', 1, 'alone', { tokens: kept[1].tokens }), 'its limit is the alone mode\'s at its own calldata');
  assert.ok(paysOwnGas(kept[1]));
  assert.equal(lone.state, 'queued', 'kept (the real API simulates it and the real sender lands it in the anvil test)');
  // a transfer (two notes out) and a cross-out's exit data length go the same way
  const two = await walletOn({ chain: dualChain(true).chain, relay, notes: [UNITS] });
  const sent = await two.w.send({ to: payee.address, asset: ETH, units: 500n });
  assert.equal(kept.at(-1).mode, 'alone'); assert.equal(kept.at(-1).outs, 2); assert.equal(sent.fee, BigInt(quote('alone').fees[2]));
  assert.ok(BigInt(server.quoteOf(info, { to: POOL, asset: String(ETH), mode: 'alone', exitBytes: 416 }).fees[2]) > BigInt(quote('alone').fees[2]), 'exit data is priced into an alone quote');
  // thrown between this relayer's fast quote and the proof: the packet goes alone with the fee the person agreed to (the fast quote's), and
  // the relayer keeps it, checked as the packet alone it is and not as the fast spend it was quoted as
  const mid = dualChain((read) => read >= 2), c = await walletOn({ chain: mid.chain, relay, notes: [UNITS] });
  const caught = await c.w.withdraw({ recipient: TO, asset: ETH, units: 1000n });
  assert.equal(caught.tx.proof, ALONE); assert.equal(caught.fee, fast.fee, 'the fast quote\'s fee');
  assert.deepEqual(answers.at(-1), ['/pool-v2/relay/submit', 200, null]);
  assert.equal(kept.at(-1).mode, 'alone');
  assert.equal(kept.at(-1).gasLimit, server.limitFor(info, 'pool', 1, 'alone', { tokens: kept.at(-1).tokens }));
  assert.ok(paysOwnGas(kept.at(-1)));
  assert.deepEqual([c.n.bls, c.n.packets, c.n.asked.length], [0, 1, 1]);
  // the other way a quote cannot be stretched: the same spend tagged fast (a BLS proof before the same packet) is checked as a fast spend.
  // With a fee that just pays for the packet alone it is refused, and the fee it would need is a fast spend's
  const tx = decodeTxCall(txCall('transact', lone.tx)).tx;
  const needOf = (proof) => { try { server.checkSubmit(info, { chainId: String(CHAIN), to: POOL, data: txCall('transact', { ...tx, proof, fee: 1n }) }); } catch (e) { assert.equal(e.status, 402); return BigInt(e.needFee); } throw new Error('taken at a fee of 1'); };
  const asFast = fastProof(new Uint8Array(512).fill(7), PACKET), needAlone = needOf(aloneProof(PACKET)), needFast = needOf(asFast);
  assert.ok(needAlone < needFast);
  const at = (proof, fee) => server.checkSubmit(info, { chainId: String(CHAIN), to: POOL, data: txCall('transact', { ...tx, proof, fee }) });
  assert.equal(at(aloneProof(PACKET), needAlone + 8n).mode, 'alone', 'a fee that pays for the packet alone carries it');
  assert.throws(() => at(asFast, needAlone + 8n), (e) => e.status === 402 && BigInt(e.needFee) > needAlone + 8n, 'and is short for the same spend sent fast');
  assert.equal(at(asFast, needFast + 8n).mode, 'fast');
});

await t('a relayer that sends no such spend (one that answers "mode is ..."): the wallet says to use your own account before anything is proven, and that works', async () => {
  const { kept, answers, relay } = apiOf({ old: true });
  // fast mode on: that relayer quotes the wallet's fast spend and keeps it
  const on = dualChain(false), a = await walletOn({ chain: on.chain, relay, notes: [UNITS] });
  await a.w.withdraw({ recipient: TO, asset: ETH, units: 1000n });
  assert.equal(kept.length, 1); assert.equal(kept[0].mode, 'fast');
  // the switch thrown: its quote refuses the mode by name
  const off = dualChain(true), b = await walletOn({ chain: off.chain, relay, notes: [UNITS] });
  const e = await b.w.withdraw({ recipient: TO, asset: ETH, units: 1000n }).then(() => null, (x) => x);
  assert.deepEqual(answers.at(-1), ['/pool-v2/relay/quote', 400, 'mode is bls, fast or slow']);
  assert.equal(e.ownAccount, true); assert.equal(e.fastOff, true);
  assert.equal(e.message, "The relayer does not send this pool's spends for now. Nothing was spent. You can send this one from your own Ethereum wallet.");
  assert.ok(!/quantum|trustless|garnish|BLS|DualMode|packet|mode is/i.test(e.message), 'plain words');
  assert.deepEqual([b.n.bls, b.n.packets, b.n.asked.length], [0, 0, 0], 'nothing proven, and the person is asked nothing');
  assert.equal(b.w.balance(ETH), UNITS, 'nothing held');
  assert.equal(kept.length, 1);
  const own = await b.w.withdraw({ recipient: TO, asset: ETH, units: 1000n, self: { from: OWN } });
  assert.equal(hex(decodeTxCall(own.call.data).tx.proof), ALONE);
  // thrown between that relayer's fast quote and the proof: the packet goes alone, the relayer refuses to carry it, and the wallet says the same
  const mid = dualChain((read) => read >= 2), c = await walletOn({ chain: mid.chain, relay, notes: [UNITS] });
  const e2 = await c.w.withdraw({ recipient: TO, asset: ETH, units: 1000n }).then(() => null, (x) => x);
  assert.deepEqual(answers.at(-1), ['/pool-v2/relay/submit', 400, 'mode is bls, fast or slow']);
  assert.equal(e2.ownAccount, true); assert.equal(e2.message, e.message);
  assert.equal(kept.length, 1, 'not kept');
  assert.equal(c.w.balance(ETH), UNITS, 'its note is free again');
  const own2 = await c.w.withdraw({ recipient: TO, asset: ETH, units: 1000n, self: { from: OWN } });
  assert.equal(hex(decodeTxCall(own2.call.data).tx.proof), ALONE);
  // a relayer that names its modes in other words of the same form is read the same way; this checkout's own refusal of a mode it has not
  // (worker/src/pool-v2-relay.js modeOf) starts "mode is" too
  assert.throws(() => server.quoteOf(apiOf().info, { to: POOL, asset: String(ETH), mode: 'other' }), (x) => x.status === 400 && /^mode is\b/.test(x.message));
  const named = await walletOn({ chain: dualChain(true).chain, relay: { quote: async () => { throw Object.assign(new Error('mode is bls or fast'), { status: 400, rejected: true }); } } });
  await assert.rejects(named.w.withdraw({ recipient: TO, asset: ETH, units: 1000n }), (x) => x.ownAccount === true && x.message === e.message);
  // any other refusal of a quote stays the relayer's own words
  const d = await walletOn({ chain: dualChain(true).chain, relay: { quote: async () => { throw Object.assign(new Error('this relayer takes no fee in that asset'), { status: 400, rejected: true }); } } });
  await assert.rejects(d.w.withdraw({ recipient: TO, asset: ETH, units: 1000n }), (x) => !x.ownAccount && /takes no fee/.test(x.message));
});

await t('no packet is sent alone on a node\'s word that fast mode is on, and nothing is proven when the switch cannot be read', async () => {
  // the wallet's read says thrown, the builder's says not (two nodes that disagree, or a chain reorganised): the pool would refuse it
  const { chain } = dualChain((read) => read === 1), relay = relayOf();
  const { w, n } = await walletOn({ chain, relay });
  await assert.rejects(w.send({ to: payee.address, asset: ETH, units: 500n }), (e) => e.fastOn === true && /Nothing was sent/.test(e.message));
  assert.deepEqual([n.bls, n.packets, relay.sent.length], [0, 0, 0]);
  assert.equal(w.balance(ETH), 1000n);
  // a node that answers something else than a bool, or nothing
  for (const bad of ['0'.repeat(63) + '2', '']) {
    const x = dualChain(bad), r2 = relayOf(), y = await walletOn({ chain: x.chain, relay: r2 });
    await assert.rejects(y.w.send({ to: payee.address, asset: ETH, units: 500n }), /did not answer a bool/);
    await assert.rejects(y.w.send({ to: payee.address, asset: ETH, units: 500n, self: { from: OWN } }), /did not answer a bool/);
    assert.deepEqual([y.n.bls, y.n.packets, y.n.asked.length, r2.asked.length, r2.sent.length], [0, 0, 0, 0, 0]);
  }
});

await t('a pool whose verifier is the BLS verifier itself has no switch: the wallet never reads one', async () => {
  const chain = fakeChain(), reads = [];
  chain.views = { get: (k) => { reads.push(k); return null; } };
  chain.shield(5n, 1000n, keys.depositInner(0)); chain.head = 10n;
  const relay = relayOf({ modes: ['bls'], fate: () => ({ state: 'refused', error: 'refused' }) });
  const w = createPoolV2Wallet({ root: ROOT, chainId: CHAIN, pool: POOL, deployBlock: 3n, rpc: chain.rpc, relay, prove: stubProve, relayers: [RELAYER], layout: 'bls' });
  const sent = await w.send({ to: payee.address, asset: ETH, units: 500n });
  assert.deepEqual(relay.asked, [{ to: POOL, asset: ETH }]);
  assert.equal(proofShape(sent.tx.proof).mode, 'bls');
  const st = await sent.settled();
  assert.equal(st.state, 'refused'); assert.ok(!('fastOff' in st));
  assert.deepEqual(reads, []);
});

await t('what the card says: a spend the switch caught is to be sent again, in plain words; its other answers are as they were', async () => {
  const { notLanded, OWN_HINT } = await import('../../dapp/pool-v2/card.js');
  assert.equal(notLanded({ state: 'landed', txHash: '0x01' }), null);
  const caught = notLanded({ state: 'refused', error: 'the spend would fail: InvalidProof()', fastOff: true });
  assert.match(caught, /Nothing was spent\. Send it again\.$/);
  const held = notLanded({ state: 'failed', error: 'reverted on chain', fastOff: true });
  assert.match(held, /Nothing was spent\..*tick “Send it from my own Ethereum wallet” and send again\.$/);
  for (const m of [caught, held, OWN_HINT]) assert.ok(!/quantum|trustless|garnish|BLS|DualMode|fastOff|packet|InvalidProof/i.test(m), m);
  // without the switch: the words the card had
  assert.equal(notLanded({ state: 'refused', error: 'x' }), 'The relayer did not send it (x). Nothing was spent; try again.');
  assert.equal(notLanded({ state: 'failed', error: 'reverted on chain' }), 'It did not go through on chain, so nothing was spent. Anyone who has it can still send it, and this relayer will not send those notes again for a week. To pay now, tick “Send it from my own Ethereum wallet”: that uses the same funds, so only one of the two can land.');
  assert.equal(notLanded({ state: 'failed', error: 'gave up' }), 'It did not go through (gave up). Nothing was spent; try again.');
  assert.equal(notLanded({ state: 'sent' }), 'The relayer has it but it has not landed yet. Refresh in a minute.');
  // the box the hint names is on the card, under Send and under Withdraw
  const src = readFileSync(new URL('../../dapp/pool-v2/card.js', import.meta.url), 'utf8');
  assert.equal(src.split('Send it from my own Ethereum wallet (no relayer').length - 1, 2);
});

done('wallet-audit/fast-off');
