// The Bitcoin key a cross-out goes to. BridgeGate.crossOut escrows the units against 32 bytes (the destination commitment) and has no way
// back; the mint on Bitcoin homes the note to the 32 bytes at its output 0 (a P2TR program) and takes them as the note's key as they are:
//   contracts/sp1/pool-s/cxfer-core/src/gate_relay.rs   `let dest_auth_key = bitcoin::output_p2tr_xonly(tx, 0).unwrap_or([0u8; 32]);`
//   contracts/sp1/pool-s/cxfer-core/src/gate_scan.rs    crossout_note_ok: `if !crate::xonly_key_valid(dest_auth_key)` is all it asks of the key
// What is minted there moves again only by BIP-340 signatures of exactly that key: a key-path spend of the output that signs the whole
// transaction (gate_relay.rs `bitcoin::note_inputs_sign_whole_tx`) and a signature over the burn's or the transfer's message
// (`crate::bip340_verify(sig, &msg, &spend.auth_key)`). So a key nobody signs for in that form keeps the note for good, and nothing on either
// chain can tell. What is checked here is the wallet's guard (dapp/pool-v2/wallet.js crossOut):
//   - with no key named the cross-out goes to the wallet's own key, which comes from the sign-in's root, the chain id and the gate
//     (dapp/pool-v2/keys.js bitcoinNotePriv), and that key signs for the minted note in both forms above;
//   - any other key is taken only with its own BIP-340 signature over a message naming the chain, the pool, the gate and the key
//     (dapp/pool-v2/btc-envelopes.js crossoutKeyMessage), and is refused before any read, quote or proof without it;
//   - no Taproot tweak is applied either way: a BIP-86 wallet's internal key is refused unless it signs as it is, and the address's own key
//     passes when its tweaked secret signs.
// No contract and no guest runs here: their rules are the lines quoted above, and the relay's reader is its JS mirror (btc-envelopes.js
// relayBurns, noteInputsSignWholeTx), which tests/pool-v2-btc-envelopes.test.mjs holds to the crate's vectors.
//   node tests/wallet-audit/crossout-key.test.mjs
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { sha256, secp, concatBytes, bytesToHex as hex, hexToBytes } from '../../dapp/vendor/tacit-deps.min.js';
import { SECP_N, verifySchnorr } from '../../dapp/bulletproofs.js';
import { makeBtcWallet } from '../../dapp/bitcoin-taproot-wallet.js';
import { poolKeys } from '../../dapp/pool-v2/keys.js';
import { createPoolV2Wallet } from '../../dapp/pool-v2/wallet.js';
import { decodeTxCall, VIEW, SEL } from '../../dapp/pool-v2/abi.js';
import { ASSET } from '../../dapp/pool-v2/model.js';
import * as E from '../../dapp/pool-v2/btc-envelopes.js';
import { fakeChain, stubProve, stubRelay, RELAYER, ETH, w32, t, done } from './harness.mjs';

const enc = (s) => new TextEncoder().encode(s);
const CHAIN = 11155111n, POOL = '0x' + '79'.repeat(20), GATE = '0x' + '9a'.repeat(20), OTHER_GATE = '0x' + '9b'.repeat(20), OTHER_POOL = '0x' + '7a'.repeat(20);
const key = (label) => new Uint8Array(sha256(enc(`wallet-audit/crossout-key/${label}`)));
const rejects = (p, re) => assert.rejects(p, (e) => { assert.match(String(e.message), re); return true; });
const UNITS = 5_000_000n, AUX = new Uint8Array(32).fill(9);
const P = makeBtcWallet({ priv: Uint8Array.from({ length: 32 }, (_, i) => (i === 31 ? 1 : 0)) }).prims;

// the guest's rule for the key, as quoted in the header
{
  const relay = readFileSync(new URL('../../contracts/sp1/pool-s/cxfer-core/src/gate_relay.rs', import.meta.url), 'utf8');
  const scan = readFileSync(new URL('../../contracts/sp1/pool-s/cxfer-core/src/gate_scan.rs', import.meta.url), 'utf8');
  assert.ok(relay.includes('let dest_auth_key = bitcoin::output_p2tr_xonly(tx, 0).unwrap_or([0u8; 32]);'));
  assert.ok(relay.includes('crate::bip340_verify(sig, &msg, &spend.auth_key)'));
  assert.ok(relay.includes('bitcoin::note_inputs_sign_whole_tx(tx, &vins)'));
  assert.ok(scan.includes('if !crate::xonly_key_valid(dest_auth_key) {'));
}

const u64be = (v) => hexToBytes(BigInt(v).toString(16).padStart(16, '0'));
const bridgeIdOf = (chain, gate) => sha256(concatBytes(enc('tacit-evm-token-v2'), u64be(chain), hexToBytes(gate.slice(2)), new Uint8Array(20)));
const bridgeId = bridgeIdOf(CHAIN, GATE);
const leafFor = (asset, units, k) => { const { cx, cy } = E.crossoutCommitment(units); return E.btcNoteLeaf(asset, cx, cy, k); };
const RELAY = '0x' + '4e'.repeat(20), LAST = '5a'.repeat(32);
const lists = (chain, gate = GATE, chainId = CHAIN) => {
  chain.views.set(`${POOL}:${SEL.tokenOf}${w32(ETH)}`, w32(0n));
  chain.views.set(`${gate}:${VIEW.bridgeIdFor}${w32(0n)}`, hex(bridgeIdOf(chainId, gate)));
  chain.views.set(`${gate}:${VIEW.headerRelay}`, w32(BigInt(RELAY)));
  chain.views.set(`${gate}:${VIEW.lastReflectionBlockHash}`, LAST);
  chain.views.set(`${RELAY}:${VIEW.canonicalSince}${LAST}`, w32(12345n));
};
/** A wallet holding one note of `units`; `shown` is what its confirmation was given, `proved` how many proofs it asked for. */
async function walletWith(units, { root = new Uint8Array(32).fill(5), chainId = CHAIN } = {}) {
  const chain = fakeChain(), relay = stubRelay({ fee: 1000n }), shown = [];
  chain.views = new Map();
  const keys = poolKeys(root, { chainId, pool: POOL });
  chain.shield(5n, units, keys.depositInner(0), ETH);
  const x = { chain, relay, keys, root, shown, proved: 0 };
  x.w = createPoolV2Wallet({ root, chainId, pool: POOL, deployBlock: 3n, rpc: chain.rpc, relay, prove: async (i) => { x.proved++; return stubProve(i); }, relayers: [RELAYER], layout: 'bls',
    confirm: async (s) => { shown.push(s); return true; }, txbtc: { asset: ASSET.TXBTC } });
  await x.w.sync();
  assert.equal(x.w.balance(ETH), units);
  lists(chain);
  return x;
}
/** Nothing left the wallet and nothing was asked of anyone: no read of a contract, no quote, no proof, no confirmation, no submission. */
const untouched = (x, units) => {
  assert.deepEqual(x.chain.viewed, [], 'no contract was read');
  assert.equal(x.relay.quotes.length, 0, 'no quote was asked for');
  assert.equal(x.proved, 0, 'nothing was proven');
  assert.equal(x.shown.length, 0, 'nothing was put to the person');
  assert.equal(x.relay.sent.length, 0, 'nothing was sent');
  assert.equal(x.w.balance(ETH), units, 'and the note is still there');
};
const sentDest = (x, i = 0) => { const { fn, tx } = decodeTxCall(x.relay.sent[i].data); assert.equal(fn, 'crossOut'); return tx; };

// BIP-340 and BIP-341 written out here, apart from the code under test
const tagged = (tag, ...parts) => { const th = createHash('sha256').update(tag).digest(); const h = createHash('sha256').update(th).update(th); for (const p of parts) h.update(p); return new Uint8Array(h.digest()); };
const big = (b) => BigInt('0x' + hex(b));
const b32 = (n) => hexToBytes(n.toString(16).padStart(64, '0'));
/** The secret a BIP-86 wallet signs with for the address of its internal key P = d·G (BIP-341 taproot_tweak_seckey): d, negated where P's y
 * is odd, plus int(taggedHash("TapTweak", x(P))), mod n. */
const bip86Secret = (priv) => {
  const d0 = big(priv), comp = secp.ProjectivePoint.BASE.multiply(d0).toRawBytes(true);
  return b32(((comp[0] === 2 ? d0 : SECP_N - d0) + big(tagged('TapTweak', comp.slice(1)))) % SECP_N);
};
const oddY = (priv) => secp.ProjectivePoint.BASE.multiply(big(priv)).toRawBytes(true)[0] === 3;

await t('the message a key signs names the chain, the pool, the gate and the key, and nothing else', async () => {
  const k = E.xonlyOf(key('theirs'));
  const want = tagged('tacit-pool-v2/crossout-key/v1', u64be(CHAIN), hexToBytes(POOL.slice(2)), hexToBytes(GATE.slice(2)), k);
  assert.equal(E.CROSSOUT_KEY_TAG, 'tacit-pool-v2/crossout-key/v1');
  assert.equal(hex(E.crossoutKeyMessage({ chainId: CHAIN, pool: POOL, gate: GATE, destKey: k })), hex(want));
  // each of the four changes it
  const base = { chainId: CHAIN, pool: POOL, gate: GATE, destKey: k };
  const seen = new Set([hex(want)]);
  for (const over of [{ chainId: 1n }, { pool: OTHER_POOL }, { gate: OTHER_GATE }, { destKey: E.xonlyOf(key('another')) }]) seen.add(hex(E.crossoutKeyMessage({ ...base, ...over })));
  assert.equal(seen.size, 5);
  assert.throws(() => E.crossoutKeyMessage({ ...base, chainId: 0n }), /chain id/);
  assert.throws(() => E.crossoutKeyMessage({ ...base, destKey: new Uint8Array(32) }), /not an x-only point/);
  // the holder's signature is plain BIP-340 by the key named, over that message
  const sig = E.crossoutKeyProof({ ...base, priv: key('theirs'), aux: AUX });
  assert.equal(sig.length, 64);
  assert.ok(verifySchnorr(sig, want, k));
  assert.deepEqual(E.crossoutKeyHeld({ ...base, proof: sig }), { ok: true });
  assert.deepEqual(E.crossoutKeyHeld({ ...base, proof: '0x' + hex(sig) }), { ok: true }, 'as hex too');
  assert.deepEqual(E.crossoutKeyHeld({ ...base }), { ok: false, why: 'none' });
  assert.deepEqual(E.crossoutKeyHeld({ ...base, proof: sig.slice(1) }), { ok: false, why: 'malformed' });
  assert.deepEqual(E.crossoutKeyHeld({ ...base, proof: new Uint8Array(64) }), { ok: false, why: 'other' });
});

await t("with no key named a cross-out goes to this wallet's own Bitcoin key: from the root, the chain id and the gate alone", async () => {
  const x = await walletWith(UNITS + 1000n);
  const sent = await x.w.crossOut({ gate: GATE, units: UNITS });
  assert.equal(sent.state, 'queued');
  // the derivation, written out with Node's HMAC: seed = prf(root, "tacit-v2-seed"); k = prf(seed, "tacit-pool-v2-btc-note");
  // wide = prf(k, label ‖ chain id (32) ‖ gate (20) ‖ BE32(index) ‖ 0) ‖ prf(k, ... ‖ 1); the secret = wide mod (n − 1) + 1
  const hm = (k, ...parts) => { const h = createHmac('sha256', k); for (const p of parts) h.update(p); return new Uint8Array(h.digest()); };
  const privOf = (root, chain, gate, index = 0) => {
    const k = hm(hm(root, 'tacit-v2-seed'), 'tacit-pool-v2-btc-note');
    const tail = [b32(BigInt(chain)), hexToBytes(gate.slice(2)), Uint8Array.of(index >>> 24, (index >>> 16) & 255, (index >>> 8) & 255, index & 255)];
    const wide = big(concatBytes(hm(k, 'tacit-pool-v2-btc-note-at', ...tail, Uint8Array.of(0)), hm(k, 'tacit-pool-v2-btc-note-at', ...tail, Uint8Array.of(1))));
    return b32((wide % (SECP_N - 1n)) + 1n);
  };
  const priv = privOf(x.root, CHAIN, GATE), own = E.xonlyOf(priv);
  assert.equal(hex(x.keys.bitcoinNotePriv({ chainId: CHAIN, gate: GATE })), hex(priv));
  const tx = sentDest(x);
  assert.equal(tx.exit, UNITS); assert.equal(tx.recipient, GATE);
  assert.equal(hex(tx.exitData), hex(leafFor(bridgeId, UNITS, own)), "the destination is the leaf of the note minted to the wallet's own key");
  assert.equal(x.shown.length, 1); assert.equal(x.shown[0].bitcoinKey, hex(own)); assert.equal(x.shown[0].ownBitcoinKey, true);
  // a wallet made again from the same root, with nothing kept, has the same key; another root, chain, gate or index has another
  assert.equal(hex(poolKeys(x.root, { chainId: CHAIN, pool: POOL }).bitcoinNotePriv({ chainId: CHAIN, gate: GATE.toUpperCase().replace('0X', '0x') })), hex(priv), 'the gate in capitals is the same gate');
  assert.equal(hex(poolKeys(x.root).bitcoinNotePriv({ chainId: CHAIN, gate: GATE })), hex(priv), 'and the key names no pool: the gate is the bridge');
  const others = [poolKeys(new Uint8Array(32).fill(6)).bitcoinNotePriv({ chainId: CHAIN, gate: GATE }), x.keys.bitcoinNotePriv({ chainId: 1n, gate: GATE }),
    x.keys.bitcoinNotePriv({ chainId: CHAIN, gate: OTHER_GATE }), x.keys.bitcoinNotePriv({ chainId: CHAIN, gate: GATE }, 1)];
  assert.equal(new Set([hex(priv), ...others.map(hex)]).size, 5);
  assert.equal(hex(others[1]), hex(privOf(x.root, 1n, GATE))); assert.equal(hex(others[2]), hex(privOf(x.root, CHAIN, OTHER_GATE))); assert.equal(hex(others[3]), hex(privOf(x.root, CHAIN, GATE, 1)));
  assert.throws(() => x.keys.bitcoinNotePriv({ chainId: CHAIN, gate: '0x1234' }), /one gate/);
  assert.throws(() => x.keys.bitcoinNotePriv({ gate: GATE }), /one gate/);
  for (const bad of [-1, 1.5, 2 ** 31, '0']) assert.throws(() => x.keys.bitcoinNotePriv({ chainId: CHAIN, gate: GATE }, bad), /numbered from 0/);
  // key 1 through the wallet, and the wallet's own key named outright needs no signature
  const y = await walletWith(UNITS + 1000n);
  await y.w.crossOut({ gate: GATE, units: UNITS, keyIndex: 1 });
  assert.equal(hex(sentDest(y).exitData), hex(leafFor(bridgeId, UNITS, E.xonlyOf(others[3]))));
  const z = await walletWith(UNITS + 1000n);
  await z.w.crossOut({ gate: GATE, units: UNITS, destKey: own });
  assert.equal(hex(sentDest(z).exitData), hex(leafFor(bridgeId, UNITS, own))); assert.equal(z.shown[0].ownBitcoinKey, true);
  // a signature with no key to check it against is refused, not dropped
  const v = await walletWith(UNITS + 1000n);
  await rejects(v.w.crossOut({ gate: GATE, units: UNITS, destProof: new Uint8Array(64) }), /A signature was given with no Bitcoin key/);
  untouched(v, UNITS + 1000n);
});

await t("the wallet's own key signs for what is minted to it, in both forms the relay asks for", async () => {
  const x = await walletWith(UNITS + 1000n);
  await x.w.crossOut({ gate: GATE, units: UNITS });
  const tx = sentDest(x);
  // a wallet that has only the root again
  const priv = poolKeys(x.root).bitcoinNotePriv({ chainId: CHAIN, gate: GATE }), own = E.xonlyOf(priv);
  // the mint for the destination the chain holds: output 0 is P2TR to the key as it is
  const fundPriv = key('funding'), change = E.p2trScript(E.xonlyOf(fundPriv));
  const fund = (label, value) => ({ txid: hex(sha256(enc(`wallet-audit/crossout-key/${label}`))), vout: 0, value, priv: fundPriv, type: 'p2wpkh' });
  const plan = E.prepareCrossoutMint({ asset: bridgeId, claimId: key('claim'), units: tx.exit, destKey: own, destCommitment: tx.exitData, carrierPriv: key('carrier') });
  const commit = E.buildCommitTx({ commits: [plan.commit], funding: [fund('fund', 200_000)], change: { value: 200_000 - plan.commit.value - 2_000, script: change }, aux: AUX });
  const mint = E.buildCrossoutMintReveal(plan, { commitOutpoint: { txid: commit.txid, vout: 0 }, funding: [fund('fund 2', 3_000)], outputs: [{ value: 2_000, script: change }], aux: AUX,
    admission: { genesisHeight: 900_000, tipHeight: 900_011, times: Array(11).fill(1_800_007_200), entryTime: 1_800_000_000 } });
  assert.equal(hex(mint.tx.outputs[0].script), '5120' + hex(own), 'OP_1 PUSH32 <the key>: the output key is the key itself, untweaked');
  // the note, burned by the key from the root: gate_relay.rs asks a key-path spend that signs the whole transaction and the key's
  // signature over the burn's message
  const cb = E.gateChainBinding(CHAIN, GATE);
  const note = { txid: mint.txid, vout: 0, value: Number(mint.tx.outputs[0].value), priv, asset: bridgeId, cx: plan.cx, cy: plan.cy, bound: 0, leaf: plan.leaf, units: tx.exit, blinding: 0n };
  const dest = sha256(enc('wallet-audit/crossout-key/burn destination'));
  const burn = E.prepareBurn({ chainBinding: cb, burns: [{ note, rawDest: true, dest }], carrierPriv: key('carrier 2'), aux: AUX });
  const c2 = E.buildCommitTx({ commits: [burn.items[0].commit], funding: [fund('fund 3', 200_000)], change: { value: 200_000 - burn.items[0].commit.value - 2_000, script: change }, aux: AUX });
  const built = E.buildBurnReveal(burn, { commitOutpoints: [{ txid: c2.txid, vout: 0 }], funding: [fund('fund 4', 3_000)], outputs: [{ value: 546, script: change }], aux: AUX });
  const { cx, cy } = plan;
  const live = [{ vin: 1, txidRaw: E.rawTxid(note.txid), vout: 0, asset: bridgeId, authKey: own, cx, cy, bound: 0, nullifier: E.noteNullifier({ asset: bridgeId, cx, cy, authKey: own, bound: 0 }, cb) }];
  const r = E.relayBurns(built.raw, live, cb);
  assert.equal(r.wholeTx, true); assert.equal(hex(r.burned[0]), hex(dest), 'the relay reads the burn: the note key signed its message');
  // and the note input's witness is a valid BIP-341 key-path signature under the mint's output 0
  const prev = [{ value: burn.items[0].commit.value, script: burn.items[0].commit.spk }, { value: note.value, script: mint.tx.outputs[0].script }, { value: 3_000, script: E.p2wpkhScriptOf(fundPriv) }];
  const w = built.tx.inputs[1].witness;
  assert.equal(w.length, 1); assert.equal(w[0].length, 64);
  assert.ok(verifySchnorr(w[0], P.tapSighashKeyPath(built.tx, 1, prev, 0), own), 'the key-path spend of the minted output verifies under the key');
  // somebody else's key does neither: the builder refuses to declare the note under a key that does not hold it
  assert.throws(() => E.prepareBurn({ chainBinding: cb, burns: [{ note: { ...note, priv: key('not the holder') }, rawDest: true, dest }], carrierPriv: key('carrier 2'), aux: AUX }), /another note|leaf/);
});

await t('another key with no signature is refused before any read, quote or proof', async () => {
  const x = await walletWith(UNITS + 1000n);
  const theirs = E.xonlyOf(key('theirs'));
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: theirs }), /not this wallet's own needs that key's signature.*Nothing was sent\./);
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: theirs, self: { from: '0x' + '51'.repeat(20) } }), /needs that key's signature/);
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: hex(theirs) }), /needs that key's signature/);
  // the wallet's key at another gate, chain or index is not its key here
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: E.xonlyOf(x.keys.bitcoinNotePriv({ chainId: CHAIN, gate: OTHER_GATE })) }), /needs that key's signature/);
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: E.xonlyOf(x.keys.bitcoinNotePriv({ chainId: CHAIN, gate: GATE }, 1)) }), /needs that key's signature/);
  // a signature that is not the key's, for this chain, pool, gate and key
  const at = { chainId: CHAIN, pool: POOL, gate: GATE };
  const good = E.crossoutKeyProof({ ...at, priv: key('theirs'), aux: AUX });
  const wrong = [
    ['by another key', E.crossoutKeyProof({ ...at, priv: key('somebody'), aux: AUX })],
    ['for another chain', E.crossoutKeyProof({ ...at, chainId: 1n, priv: key('theirs'), aux: AUX })],
    ['for another pool', E.crossoutKeyProof({ ...at, pool: OTHER_POOL, priv: key('theirs'), aux: AUX })],
    ['for another gate', E.crossoutKeyProof({ ...at, gate: OTHER_GATE, priv: key('theirs'), aux: AUX })],
    ['over the key alone', E.bip340Sign(sha256(theirs), key('theirs'), AUX)],
    ['with one bit changed', Uint8Array.from(good, (b, i) => (i === 40 ? b ^ 1 : b))],
    ['all zero', new Uint8Array(64)],
  ];
  for (const [what, proof] of wrong) await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: theirs, destProof: proof }), /That signature is not this Bitcoin key's for this chain, pool and gate/).catch((e) => { throw new Error(`${what}: ${e.message}`); });
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: theirs, destProof: good.slice(0, 63) }), /signature is 64 bytes/);
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: theirs, destProof: 'not hex' }), /signature is 64 bytes/);
  // a signature good at one gate is not one at another
  lists(x.chain, OTHER_GATE);
  await rejects(x.w.crossOut({ gate: OTHER_GATE, units: UNITS, destKey: theirs, destProof: good }), /That signature is not this Bitcoin key's/);
  untouched(x, UNITS + 1000n);
});

await t("another key with its holder's signature is taken, to the key as it is", async () => {
  const x = await walletWith(UNITS + 1000n);
  const theirs = E.xonlyOf(key('theirs'));
  const proof = E.crossoutKeyProof({ chainId: CHAIN, pool: POOL, gate: GATE, priv: key('theirs') }); // fresh auxiliary randomness
  const sent = await x.w.crossOut({ gate: GATE, units: UNITS, destKey: theirs, destProof: proof });
  assert.equal(sent.state, 'queued'); assert.equal(x.relay.sent.length, 1);
  assert.equal(hex(sentDest(x).exitData), hex(leafFor(bridgeId, UNITS, theirs)));
  assert.equal(x.shown[0].bitcoinKey, hex(theirs)); assert.equal(x.shown[0].ownBitcoinKey, false);
  // the signature is no part of what is sent: it is checked here and goes nowhere
  assert.ok(!x.relay.sent[0].data.includes(hex(proof).slice(0, 32)));
  // hex for both, and from the person's own account
  const y = await walletWith(UNITS + 1000n);
  const own = await y.w.crossOut({ gate: GATE, units: UNITS, destKey: '0x' + hex(theirs), destProof: '0x' + hex(proof), self: { from: '0x' + '51'.repeat(20) } });
  assert.ok(own.self);
  assert.equal(hex(decodeTxCall(own.call.data).tx.exitData), hex(leafFor(bridgeId, UNITS, theirs)));
});

await t('BIP-86: no tweak is applied; an internal key is refused unless it signs as it is, and the address key passes when its tweaked secret signs', async () => {
  // BIP-86's own vectors for the address key of an internal key (m/86'/0'/0'/0/0, 0/1 and 1/0 of its test mnemonic)
  for (const [internal, output] of [
    ['cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115', 'a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c'],
    ['83dfe85a3151d2517290da461fe2815591ef69f2b18a2ce63f01697a8b313145', 'a82f29944d65b86ae6b5e5cc75e294ead6c59391a1edc5e016e3498c67fc7bbb'],
    ['399f1b2f4393f29a18c937859c5dd8a77350103157eb880f02e8c08214277cef', '882d74e5d0572d5a816cef0041a96b6c1de832f6f9676d9605c44d5e9a97d3dc'],
  ]) assert.equal(hex(E.bip86OutputKey(internal)), output);
  const at = { chainId: CHAIN, pool: POOL, gate: GATE };
  // a BIP-86 wallet: internal key P (secret d), address key Q = P + H(P)·G (secret d'), and only d' ever signs in that wallet
  const labels = ['bip86 a', 'bip86 b', 'bip86 c', 'bip86 d', 'bip86 e', 'bip86 f'];
  assert.deepEqual([...new Set(labels.map((l) => oddY(key(l))))].sort(), [false, true], 'internal keys of both parities are among these');
  for (const label of labels) {
    const d = key(label), Pk = E.xonlyOf(d), dq = bip86Secret(d), Q = E.xonlyOf(dq);
    assert.equal(hex(E.bip86OutputKey(Pk)), hex(Q)); assert.notEqual(hex(Pk), hex(Q));
    // the internal key named with nothing: refused
    const x = await walletWith(UNITS + 1000n);
    await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: Pk }), /needs that key's signature/);
    // the internal key named, signed by the wallet's signer (the tweaked secret) over the message for the key named: refused, and the error names Q
    const byQforP = E.bip340Sign(E.crossoutKeyMessage({ ...at, destKey: Pk }), dq, AUX);
    assert.deepEqual(E.crossoutKeyHeld({ ...at, destKey: Pk, proof: byQforP }), { ok: false, why: 'bip86', outputKey: Q });
    await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: Pk, destProof: byQforP }), new RegExp(`by the BIP-86 address key of the key named \\(${hex(Q)}\\), not by the key named.*Nothing was sent\\.`));
    // the address key named, with a signature made for the internal key (by either secret): refused
    await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: Q, destProof: byQforP }), /That signature is not this Bitcoin key's/);
    await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: Q, destProof: E.crossoutKeyProof({ ...at, priv: d, aux: AUX }) }), /That signature is not this Bitcoin key's/);
    untouched(x, UNITS + 1000n);
    // the address key named and signed for by the tweaked secret: taken, and minted to Q as it is (the output a BIP-86 wallet watches)
    await x.w.crossOut({ gate: GATE, units: UNITS, destKey: Q, destProof: E.crossoutKeyProof({ ...at, priv: dq, aux: AUX }) });
    assert.equal(hex(sentDest(x).exitData), hex(leafFor(bridgeId, UNITS, Q)));
    assert.equal(hex(E.p2trScript(Q)), '5120' + hex(Q));
    // the internal key named and signed for by its own secret, untweaked: taken as it is. Whoever signs that way holds the key the note
    // is homed to; a BIP-86 wallet of the same seed does not show that output as its own
    const y = await walletWith(UNITS + 1000n);
    await y.w.crossOut({ gate: GATE, units: UNITS, destKey: Pk, destProof: E.crossoutKeyProof({ ...at, priv: d, aux: AUX }) });
    assert.equal(hex(sentDest(y).exitData), hex(leafFor(bridgeId, UNITS, Pk)));
    assert.notEqual(hex(leafFor(bridgeId, UNITS, Pk)), hex(leafFor(bridgeId, UNITS, Q)));
  }
});

await t('the checks that were there are still there: a key that is no point, a short key, zero units', async () => {
  const x = await walletWith(UNITS + 1000n);
  let offCurve = null;
  for (let i = 1; !offCurve; i++) { const k = new Uint8Array(32); k[31] = i; if (!E.isValidXonly(k)) offCurve = k; }
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: offCurve }), /not an x-only point/);
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: offCurve, destProof: new Uint8Array(64) }), /not an x-only point/);
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: hex(E.xonlyOf(key('theirs'))).slice(2) }), /32 bytes/);
  await rejects(x.w.crossOut({ gate: GATE, units: 0n }), /units/);
  await rejects(x.w.crossOut({ gate: '0x1234', units: UNITS }), /not an Ethereum address/);
  untouched(x, UNITS + 1000n);
});

done('wallet-audit/crossout-key');
