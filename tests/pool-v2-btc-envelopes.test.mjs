// The Bitcoin side of the V2 bridge (dapp/pool-v2/btc-envelopes.js): byte layouts of the 0x2B burn, 0x39 bound transfer and 0x6F
// cross-out mint, their signature messages, the tapleaf and commit output, the reveal transactions and every wallet guard. It also
// builds the cross-language vectors that contracts/sp1/pool-s/cxfer-core/tests/v2_wire_vectors.rs checks with the relay crate's
// own functions, and fails if they differ from the committed files (keys and signature randomness are fixed, so they are stable).
//   node tests/pool-v2-btc-envelopes.test.mjs
//   V2_WIRE_WRITE=1 node tests/pool-v2-btc-envelopes.test.mjs     rewrites the vector files
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256, keccak_256, concatBytes, bytesToHex, hexToBytes } from '../dapp/vendor/tacit-deps.min.js';
import { pedersenCommit, verifySchnorr } from '../dapp/bulletproofs.js';
import { makeBtcWallet } from '../dapp/bitcoin-taproot-wallet.js';
import * as E from '../dapp/pool-v2/btc-envelopes.js';

let n = 0;
const t = (name, f) => { f(); n++; console.log(`ok - ${name}`); };
const enc = new TextEncoder();
const hx = (b) => bytesToHex(b);
const key = (label) => sha256(enc.encode(`v2-wire/${label}`));
const AUX = new Uint8Array(32);
const CHAIN_ID = 1n, GATE = '75'.repeat(20);
const CB = E.gateChainBinding(CHAIN_ID, GATE);
const ASSET = keccak_256(enc.encode('v2-wire/asset'));
const P = makeBtcWallet({ priv: key('prims') }).prims;
const tagged = (tag, m) => { const th = sha256(enc.encode(tag)); return sha256(concatBytes(th, th, m)); };
const u32le = (v) => Uint8Array.of(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
const comp = (v, r) => pedersenCommit(v, r).toRawBytes(true);
const txidOf = (label) => hx(sha256(enc.encode(`v2-wire/txid/${label}`)));
const throwsWith = (f, re) => assert.throws(f, (e) => re.test(e.message), `expected ${re}`);
// the relay crate's conserving two-note transfer (kernel + BP+ range proof), the body of the 0x39 vectors
const FIXTURE = JSON.parse(readFileSync(new URL('../contracts/sp1/pool-s/fixtures/cxfer_conservation_diff.json', import.meta.url))).vectors.find((v) => v.name === 'conserving_m2');
const strip = (h) => h.replace(/^0x/, '');
let offCurve = null;
for (let i = 1; !offCurve; i++) { const x = new Uint8Array(32); x[31] = i; if (!E.isValidXonly(x)) offCurve = x; }

// ── a small world: notes, carriers, funding ──
// the leaf a note is found under in the gate's Bitcoin note tree: a wallet's scanner gives it, and the builders require it
const leafOf = (n, cb = CB) => {
  const { cx, cy } = E.commitmentXY(n.commitment), k = E.xonlyOf(n.priv);
  return n.bound === 1 ? E.btcNoteLeafBound(n.asset, cx, cy, k, cb) : E.btcNoteLeaf(n.asset, cx, cy, k);
};
const note = (label, { vout = 0, value = 546, amount = 1000n, blinding = 7n, bound = 0, asset = ASSET } = {}) => {
  const n = { txid: txidOf(label), vout, value, priv: key(label), asset, commitment: comp(amount, blinding), bound };
  return { ...n, leaf: leafOf(n) };
};
// a note whose fields a test changed, under the leaf those fields give (the builders' other guards are what the test is after)
const withLeaf = (n, cb = CB) => ({ ...n, leaf: leafOf(n, cb) });
const CARRIER = key('carrier');
// a P2TR funding coin is given as clean (the wallet's own change); the funding rule has its own test
const fund = (label, value = 200_000, type = 'p2tr') => ({ txid: txidOf(label), vout: 0, value, priv: key(label), type, ...(type === 'p2tr' ? { clean: true } : {}) });
const CHANGE = E.p2trScript(E.xonlyOf(key('change')));
// the block time rule a mint reveal is built against (exits.js crossoutMintReasons), here long past: the vectors are of the
// transaction, which the rule's inputs are no part of (tests/wallet-audit/crossout-mint-wait.test.mjs holds the rule itself)
const ADMITTED = { genesisHeight: 900_000, tipHeight: 900_011, times: Array(11).fill(1_800_007_200), entryTime: 1_800_000_000 };
const commitTx = (commits, label = 'fund') => {
  const f = fund(label);
  const total = commits.reduce((s, c) => s + c.value, 0);
  return E.buildCommitTx({ commits, funding: [f], change: { value: f.value - total - 2_000, script: CHANGE }, aux: AUX });
};
const outpoints = (c, k) => Array.from({ length: k }, (_, i) => ({ txid: c.txid, vout: i }));
// a raw input for assembleTx (no flow checks), for the transactions the flow builders refuse
const rawIn = {
  carrier: (op, commit, priv = CARRIER, sighash = 0) => ({ txid: op.txid, vout: op.vout, value: commit.value, spk: commit.spk, role: 'carrier', priv, commit, sighash }),
  note: (nt, sighash = 0) => ({ txid: nt.txid, vout: nt.vout, value: nt.value, spk: E.p2trScript(E.xonlyOf(nt.priv)), role: 'note', priv: nt.priv, sighash }),
};
const relayNote = (nt, vin, cb = CB) => {
  const authKey = E.xonlyOf(nt.priv);
  const { cx, cy } = E.commitmentXY(nt.commitment);
  return { vin, txidRaw: E.rawTxid(nt.txid), vout: nt.vout, asset: nt.asset, authKey, cx, cy, bound: nt.bound, nullifier: E.noteNullifier({ asset: nt.asset, cx, cy, authKey, bound: nt.bound }, cb) };
};
const noteJson = (r) => ({ vin: r.vin, prevTxidRaw: hx(r.txidRaw), prevVout: r.vout, asset: hx(r.asset), cx: hx(r.cx), cy: hx(r.cy), authKey: hx(r.authKey), bound: r.bound, nullifier: hx(r.nullifier) });
const txJson = (raw) => {
  const r = E.readTx(raw);
  return {
    inputs: r.inputs.map((i) => ({ txidRaw: hx(i.txidRaw), vout: i.vout })),
    envelopes: E.taprootEnvelopes(raw).map((e) => ({ vin: e.vin, payload: hx(e.payload) })),
    input0Envelope: (() => { const e = E.extractTaprootEnvelope(raw); return e ? hx(e) : null; })(),
  };
};
// every witness is a valid Bitcoin signature for its input (key path, script path or P2WPKH)
const prevoutsOf = (tx, known) => tx.inputs.map((i) => known.get(`${i.txid}:${i.vout}`));
function checkWitnesses(built, known) {
  const prev = prevoutsOf(built.tx, known);
  built.tx.inputs.forEach((inp, i) => {
    const w = inp.witness;
    const ht = (s) => (s.length === 65 ? s[64] : 0);
    if (w.length === 1) {
      const key = E.p2trKeyOf(prev[i].script);
      assert.ok(verifySchnorr(w[0].slice(0, 64), P.tapSighashKeyPath(built.tx, i, prev, ht(w[0])), key), `key-path signature of input ${i}`);
    } else if (w.length === 3) {
      const signer = E.parseEnvelopeScript(w[1]).signer;
      assert.ok(verifySchnorr(w[0].slice(0, 64), P.tapSighash(built.tx, i, prev, P.tapLeafHash(w[1]), ht(w[0])), signer), `script-path signature of input ${i}`);
      const internal = w[2].slice(1);
      const { Q_xonly, parity } = P.tweakedOutputKey(internal, P.tapLeafHash(w[1]));
      assert.deepEqual(E.p2trKeyOf(prev[i].script), Q_xonly, `input ${i}'s tapleaf and control block open its prevout`);
      assert.equal(w[2][0], 0xc0 | parity, 'control byte: leaf version 0xc0 and the output key parity');
    } else assert.equal(w.length, 2, 'a P2WPKH witness');
  });
}
const known = new Map();
const remember = (built) => built.tx.outputs.forEach((o, v) => known.set(`${built.txid}:${v}`, { value: Number(o.value), script: o.script }));
const rememberIn = (op, value, script) => known.set(`${op.txid}:${op.vout}`, { value, script });
const rememberNote = (nt) => rememberIn(nt, nt.value, E.p2trScript(E.xonlyOf(nt.priv)));

// ── messages and layouts ──

t('the chain binding is keccak(uint256 chain id ‖ gate address)', () => {
  const w = new Uint8Array(52); w[31] = 1; w.set(hexToBytes(GATE), 32);
  assert.equal(hx(CB), hx(keccak_256(w)));
});

t('note leaves and nullifiers: plain and bound domains', () => {
  const nt = note('noteA'); const { cx, cy } = E.commitmentXY(nt.commitment); const ak = E.xonlyOf(nt.priv);
  const plain = keccak_256(concatBytes(ASSET, cx, cy, ak, enc.encode('tacit-btc-note-v1')));
  const bound = keccak_256(concatBytes(ASSET, cx, cy, ak, CB, enc.encode('tacit-btc-note-bound')));
  assert.equal(hx(E.btcNoteLeaf(ASSET, cx, cy, ak)), hx(plain));
  assert.equal(hx(E.btcNoteLeafBound(ASSET, cx, cy, ak, CB)), hx(bound));
  assert.equal(hx(E.noteNullifier({ asset: ASSET, cx, cy, authKey: ak, bound: 0 }, CB)), hx(keccak_256(concatBytes(plain, enc.encode('spent')))));
  assert.equal(hx(E.noteNullifier({ asset: ASSET, cx, cy, authKey: ak, bound: 1 }, CB)), hx(keccak_256(concatBytes(bound, enc.encode('spent')))));
  assert.throws(() => E.noteNullifier({ asset: ASSET, cx, cy, authKey: ak, bound: 2 }, CB));
});

t('0x2B burn envelope: 161-byte body, then the owner signature over burnAuthMessage', () => {
  const nt = note('noteA', { vout: 1 });
  const plan = E.prepareBurn({ chainBinding: CB, burns: [{ note: nt, rawDest: true, dest: keccak_256(enc.encode('destA')), poolRoot: new Uint8Array(32).fill(0x99) }], carrierPriv: CARRIER, aux: AUX });
  const env = plan.items[0].envelope;
  assert.equal(env.length, 225);
  assert.equal(env[0], 0x2b);
  assert.equal(hx(env.slice(1, 33)), hx(ASSET));
  assert.equal(hx(env.slice(33, 65)), '99'.repeat(32), 'pool root field');
  assert.equal(hx(env.slice(65, 97)), hx(relayNote(nt, 0).nullifier), 'the note nullifier');
  assert.equal(hx(env.slice(97, 129)), hx(keccak_256(enc.encode('destA'))));
  assert.equal(hx(env.slice(129, 161)), hx(CB), 'target = this deployment');
  const msg = tagged('tacit-pool-s/burn-auth/v1', concatBytes(CB, env.slice(0, 161), hexToBytes(nt.txid).reverse(), u32le(1)));
  assert.equal(hx(E.burnAuthMessage(CB, env.slice(0, 161), E.rawTxid(nt.txid), 1)), hx(msg));
  assert.ok(verifySchnorr(env.slice(161), msg, E.xonlyOf(nt.priv)), 'signed by the note key');
  assert.ok(!verifySchnorr(env.slice(161), msg, E.xonlyOf(key('noteB'))), 'and by no other key');
  const p = E.parseBurnEnvelope(env);
  assert.equal(hx(p.nullifier), hx(env.slice(65, 97)));
  assert.equal(E.parseBurnEnvelope(env.slice(0, 161)), null, 'an unsigned 161-byte body does not parse');
  assert.equal(E.parseBurnEnvelope(concatBytes(env, Uint8Array.of(0))), null, 'nor one with a trailing byte');
});

t('0x6F cross-out mint envelope: 169 bytes, units big-endian, zero owner, commitment units·H', () => {
  const plan = E.prepareCrossoutMint({ asset: ASSET, claimId: keccak_256(enc.encode('claim')), units: 0x0102030405060708n, destKey: E.xonlyOf(key('minter')), carrierPriv: CARRIER });
  const env = plan.envelope;
  assert.equal(env.length, 169);
  assert.equal(env[0], 0x6f);
  assert.equal(hx(env.slice(33, 65)), hx(keccak_256(enc.encode('claim'))));
  assert.equal(hx(env.slice(129, 161)), '00'.repeat(32));
  assert.equal(hx(env.slice(161)), '0102030405060708');
  const c = pedersenCommit(0x0102030405060708n, 0n).toRawBytes(false);
  assert.equal(hx(env.slice(65, 129)), hx(c.slice(1)), 'Cx ‖ Cy = units·H');
  assert.equal(E.parseCrossoutMintEnvelope(env).units, 0x0102030405060708n);
});

t('0x39 bound envelope: the body, then one signature per spent note over boundAuthMessage', () => {
  const w = boundWorld();
  const plan = E.prepareBound({ chainBinding: CB, body: w.body, notes: w.notes, outputKeys: w.outKeys, carrierPriv: CARRIER, aux: AUX });
  const env = plan.envelope;
  assert.equal(env.length, w.body.length + 128);
  const p = E.parseBoundEnvelopeSigned(env);
  assert.equal(p.bodyLen, w.body.length);
  assert.equal(p.sigs.length, 2);
  const m = [CB, u32le(w.body.length), w.body, Uint8Array.of(2)];
  for (const nt of w.notes) m.push(hexToBytes(nt.txid).reverse(), u32le(nt.vout));
  m.push(Uint8Array.of(2), ...w.outKeys);
  const msg = tagged('tacit-pool-s/bound-auth/v1', concatBytes(...m));
  w.notes.forEach((nt, i) => assert.ok(verifySchnorr(p.sigs[i], msg, E.xonlyOf(nt.priv)), `note ${i} signs`));
});

t('the tapleaf: <key> CHECKSIG FALSE IF "TACIT" 0x01 <payload in pushes of at most 520> ENDIF, read back whole', () => {
  const w = boundWorld();
  const plan = E.prepareBound({ chainBinding: CB, body: w.body, notes: w.notes, outputKeys: w.outKeys, carrierPriv: CARRIER, aux: AUX });
  const s = plan.commit.tapscript;
  assert.equal(s[0], 0x20); assert.equal(hx(s.slice(1, 33)), hx(E.xonlyOf(CARRIER)));
  assert.deepEqual([...s.slice(33, 36)], [0xac, 0x00, 0x63]);
  assert.deepEqual([...s.slice(36, 42)], [0x05, ...enc.encode('TACIT')]);
  assert.deepEqual([...s.slice(42, 44)], [0x01, 0x01]);
  assert.equal(s[s.length - 1], 0x68);
  assert.ok(plan.envelope.length > 520, 'this envelope needs two pushes');
  assert.equal(hx(E.parseEnvelopeScript(s).payload), hx(plan.envelope));
  assert.deepEqual([...plan.commit.controlBlock.slice(1)], [...E.TAP_NUMS], 'internal key: the NUMS point');
});

// ── 0x2B burn flow ──

const burnVectors = [];
function burnVector(name, built, notes, extra = {}) {
  const r = E.relayBurns(built.raw, notes, CB);
  burnVectors.push({ name, txid: built.txid, hex: built.hex, ...txJson(built.raw), notes: notes.map(noteJson), wholeTx: r.wholeTx, burned: r.burned.map((d) => (d ? hx(d) : null)), ...extra });
  return r;
}
const dest = (label) => keccak_256(enc.encode(`v2-wire/dest/${label}`));

t('a burn of one note: carrier at vin 0, the note key-path at vin 1, burned', () => {
  const nt = note('noteA', { vout: 1 });
  const plan = E.prepareBurn({ chainBinding: CB, burns: [{ note: nt, rawDest: true, dest: dest('A') }], carrierPriv: CARRIER, aux: AUX });
  const c = commitTx(plan.items.map((i) => i.commit), 'fund-1');
  remember(c); rememberIn(fund('fund-1'), 200_000, E.p2trScript(E.xonlyOf(key('fund-1')))); rememberNote(nt);
  const built = E.buildBurnReveal(plan, { commitOutpoints: outpoints(c, 1), outputs: [{ value: 546, script: CHANGE }], aux: AUX });
  checkWitnesses(c, known); checkWitnesses(built, known);
  assert.deepEqual(built.noteVins, [1]);
  const r = burnVector('burn_one', built, [relayNote(nt, 1)], { commitHex: c.hex });
  assert.ok(r.wholeTx); assert.equal(hx(r.burned[0]), hx(dest('A')));
  assert.equal(built.fee, 546n, 'carrier 546 + note 546 in, 546 out');
});

t('a burn of two notes (one plain, one bound) in one transaction: both burned', () => {
  const a = note('noteA', { vout: 1 }), b = note('noteB', { amount: 2500n, blinding: 11n, bound: 1 });
  const plan = E.prepareBurn({ chainBinding: CB, burns: [{ note: a, rawDest: true, dest: dest('A') }, { note: b, rawDest: true, dest: dest('B') }], carrierPriv: CARRIER, aux: AUX });
  const c = commitTx(plan.items.map((i) => i.commit), 'fund-2');
  remember(c); rememberNote(a); rememberNote(b);
  const built = E.buildBurnReveal(plan, { commitOutpoints: outpoints(c, 2), outputs: [{ value: 1000, script: CHANGE }], aux: AUX });
  checkWitnesses(built, known);
  assert.deepEqual(built.carrierVins, [0, 1]); assert.deepEqual(built.noteVins, [2, 3]);
  const r = burnVector('burn_two', built, [relayNote(a, 2), relayNote(b, 3)], { commitHex: c.hex });
  assert.deepEqual(r.burned.map(hx), [hx(dest('A')), hx(dest('B'))]);
});

t('a note says whether it is bound: an omitted bound is refused, not read as 0', () => {
  // a 0x39's output has the bound nullifier; reading an omitted bound as 0 would sign the plain one, and the relay would retire the note with no burn
  const nt = note('noteB', { amount: 2500n, blinding: 11n, bound: 1 });
  const { bound, ...omitted } = nt;
  throwsWith(() => E.prepareBurn({ chainBinding: CB, burns: [{ note: omitted, rawDest: true, dest: dest('B') }], carrierPriv: CARRIER, aux: AUX }), /says whether it is bound/);
  throwsWith(() => E.prepareBurn({ chainBinding: CB, burns: [{ note: { ...omitted, bound: null }, rawDest: true, dest: dest('B') }], carrierPriv: CARRIER, aux: AUX }), /says whether it is bound/);
  E.prepareBurn({ chainBinding: CB, burns: [{ note: nt, rawDest: true, dest: dest('B') }], carrierPriv: CARRIER, aux: AUX });
});

t('two spent notes with one commitment, key and asset (one nullifier): each is burned by the envelope signed for its outpoint', () => {
  // the relay tries an envelope against each note of its nullifier that has no burn yet, in input order (`tx_burns`): the signed
  // message names the burned outpoint, so each twin takes its own envelope and its own destination
  const a = note('twinA', { vout: 1 }), b = { ...a, txid: txidOf('twinB') };
  const rn = (nt, vin) => ({ ...nt, vin, txidRaw: E.rawTxid(nt.txid), nullifier: E.noteNullifier({ asset: nt.asset, ...E.commitmentXY(nt.commitment), authKey: E.xonlyOf(nt.priv), bound: 0 }, CB), authKey: E.xonlyOf(nt.priv) });
  const plan = E.prepareBurn({ chainBinding: CB, burns: [{ note: a, rawDest: true, dest: dest('A') }, { note: b, rawDest: true, dest: dest('B') }], carrierPriv: CARRIER, aux: AUX });
  const c = commitTx(plan.items.map((i) => i.commit), 'fund-twin');
  remember(c); rememberNote(a); rememberNote(b);
  const both = E.buildBurnReveal(plan, { commitOutpoints: outpoints(c, 2), outputs: [{ value: 1000, script: CHANGE }], aux: AUX });
  const r = E.relayBurns(both.raw, [rn(a, 2), rn(b, 3)], CB);
  assert.deepEqual(r.burned.map(hx), [hx(dest('A')), hx(dest('B'))]);
  assert.equal(r.checks, 2, 'in plan order each envelope is tried once');
  // the envelopes in the other order: the first is tried against twin A (its signature is for twin B's outpoint), then against twin B
  const swapped = E.assembleTx({
    inputs: [rawIn.carrier({ txid: c.txid, vout: 1 }, plan.items[1].commit), rawIn.carrier({ txid: c.txid, vout: 0 }, plan.items[0].commit), rawIn.note(a), rawIn.note(b)],
    outputs: [{ value: 1000, script: CHANGE }], aux: AUX,
  });
  const rs = E.relayBurns(swapped.raw, [rn(a, 2), rn(b, 3)], CB);
  assert.deepEqual(rs.burned.map(hx), [hx(dest('A')), hx(dest('B'))]);
  assert.equal(rs.checks, 3);
  // sixteen twins in plan order: sixteen checks, every one burned (the cap counts signature checks)
  const many = Array.from({ length: 16 }, (_, k) => ({ ...a, txid: txidOf(`twin16-${k}`) }));
  const plan16 = E.prepareBurn({ chainBinding: CB, burns: many.map((nt, k) => ({ note: nt, rawDest: true, dest: dest(`T${k}`) })), carrierPriv: CARRIER, aux: AUX });
  const c16 = commitTx(plan16.items.map((i) => i.commit), 'fund-twin-16');
  remember(c16); many.forEach(rememberNote);
  const all = E.buildBurnReveal(plan16, { commitOutpoints: outpoints(c16, 16), outputs: [{ value: 1000, script: CHANGE }], aux: AUX });
  const r16 = E.relayBurns(all.raw, many.map((nt, k) => rn(nt, 16 + k)), CB);
  assert.equal(r16.checks, 16);
  assert.deepEqual(r16.burned.map(hx), many.map((_, k) => hx(dest(`T${k}`))));
  // a miss is a check too. Twins with their carriers in reverse order: the last envelope's note is found after a try against
  // every twin before it. Five take 5 + 4 + 3 + 2 + 1 = 15 checks and all burn; six take 6 + 5 + 4 for the last three, the
  // sixteenth check is a miss, and the first three record nothing
  const reversed = (k, tag) => {
    const ns = Array.from({ length: k }, (_, j) => ({ ...a, txid: txidOf(`${tag}-${j}`) }));
    const p = E.prepareBurn({ chainBinding: CB, burns: ns.map((nt, j) => ({ note: nt, rawDest: true, dest: dest(`${tag}${j}`) })), carrierPriv: CARRIER, aux: AUX });
    const cc = commitTx(p.items.map((i) => i.commit), `fund-${tag}`);
    const tx = E.assembleTx({
      inputs: [...p.items.map((it, j) => rawIn.carrier({ txid: cc.txid, vout: j }, it.commit)).reverse(), ...ns.map((nt) => rawIn.note(nt))],
      outputs: [{ value: 1000, script: CHANGE }], aux: AUX,
    });
    const r = E.relayBurns(tx.raw, ns.map((nt, j) => rn(nt, k + j)), CB);
    return { checks: r.checks, burned: r.burned.map((d) => (d ? hx(d) : null)), dests: ns.map((_, j) => hx(dest(`${tag}${j}`))) };
  };
  const five = reversed(5, 'rev5');
  assert.equal(five.checks, 15);
  assert.deepEqual(five.burned, five.dests);
  const six = reversed(6, 'rev6');
  assert.equal(six.checks, 16);
  assert.deepEqual(six.burned, [null, null, null, ...six.dests.slice(3)]);
});

t('a burn of sixteen notes is the most one transaction holds; seventeen is refused', () => {
  const ns = Array.from({ length: 16 }, (_, i) => note(`n16-${i}`, { amount: BigInt(100 + i), blinding: BigInt(3 + i) }));
  const plan = E.prepareBurn({ chainBinding: CB, burns: ns.map((nt, i) => ({ note: nt, rawDest: true, dest: dest(`16-${i}`) })), carrierPriv: CARRIER, aux: AUX });
  const c = commitTx(plan.items.map((i) => i.commit), 'fund-16');
  remember(c); ns.forEach(rememberNote);
  const built = E.buildBurnReveal(plan, { commitOutpoints: outpoints(c, 16), outputs: [{ value: 10_000, script: CHANGE }], aux: AUX });
  checkWitnesses(built, known);
  const r = burnVector('burn_sixteen', built, ns.map((nt, i) => relayNote(nt, 16 + i)), { commitHex: c.hex });
  assert.ok(r.burned.every(Boolean)); assert.equal(r.checks, 16);
  const seventeen = [...ns, note('n16-16')].map((nt, i) => ({ note: nt, rawDest: true, dest: dest(`17-${i}`) }));
  throwsWith(() => E.prepareBurn({ chainBinding: CB, burns: seventeen, carrierPriv: CARRIER, aux: AUX }), /at most 16 notes/);
});

t('SIGHASH_ALL (65-byte signatures) is accepted; ANYONECANPAY, NONE and SINGLE are refused', () => {
  const nt = note('noteA', { vout: 1 });
  const plan = E.prepareBurn({ chainBinding: CB, burns: [{ note: nt, rawDest: true, dest: dest('A') }], carrierPriv: CARRIER, aux: AUX });
  const c = commitTx(plan.items.map((i) => i.commit), 'fund-1');
  const all = E.buildBurnReveal(plan, { commitOutpoints: outpoints(c, 1), outputs: [{ value: 546, script: CHANGE }], sighash: E.SIGHASH_ALL, aux: AUX });
  assert.equal(all.tx.inputs[1].witness[0].length, 65); assert.equal(all.tx.inputs[1].witness[0][64], 0x01);
  checkWitnesses(all, known);
  for (const ht of [0x81, 0x83, 0x82, 0x02, 0x03, 0x80]) {
    throwsWith(() => E.buildBurnReveal(plan, { commitOutpoints: outpoints(c, 1), outputs: [{ value: 546, script: CHANGE }], sighash: ht, aux: AUX }), /SIGHASH_DEFAULT or SIGHASH_ALL only/);
  }
  throwsWith(() => E.buildBurnReveal(plan, { commitOutpoints: outpoints(c, 1), funding: [{ ...fund('fund-x'), sighash: 0x81 }], outputs: [{ value: 546, script: CHANGE }], aux: AUX }), /SIGHASH_DEFAULT or SIGHASH_ALL only/);
});

t('negative vector: a note input signed ANYONECANPAY burns nothing (the relay refuses the whole transaction)', () => {
  const nt = note('noteA', { vout: 1 });
  const plan = E.prepareBurn({ chainBinding: CB, burns: [{ note: nt, rawDest: true, dest: dest('A') }], carrierPriv: CARRIER, aux: AUX });
  const c = commitTx(plan.items.map((i) => i.commit), 'fund-1');
  const built = E.assembleTx({ inputs: [rawIn.carrier({ txid: c.txid, vout: 0 }, plan.items[0].commit), rawIn.note(nt, 0x81)], outputs: [{ value: 546, script: CHANGE }], aux: AUX });
  checkWitnesses(built, known);
  const r = burnVector('neg_burn_anyonecanpay', built, [relayNote(nt, 1)], { commitHex: c.hex });
  assert.equal(r.wholeTx, false); assert.equal(r.burned[0], null);
});

// a 0x2B naming `nt` signed by `signer` over outpoint (`txid`, `vout`), carried by its own commit output
const forgedBurn = (nt, signer, d, { vout = nt.vout } = {}) => {
  const rn = relayNote(nt, 0);
  const body = E.burnBody({ asset: nt.asset, nullifier: rn.nullifier, dest: d, target: CB });
  const env = concatBytes(body, E.bip340Sign(E.burnAuthMessage(CB, body, rn.txidRaw, vout), signer, AUX));
  return E.commitOutput({ payload: env, carrierPriv: key('attacker-carrier') });
};

t('negative vector: a decoy envelope (names the note, signed by another key) burns nothing', () => {
  const nt = note('noteA', { vout: 1 });
  const decoy = forgedBurn(nt, key('attacker'), dest('attacker'));
  const c = commitTx([decoy], 'fund-d');
  remember(c);
  const built = E.assembleTx({ inputs: [rawIn.carrier({ txid: c.txid, vout: 0 }, decoy, key('attacker-carrier')), rawIn.note(nt)], outputs: [{ value: 546, script: CHANGE }], aux: AUX });
  checkWitnesses(built, known);
  const r = burnVector('neg_burn_decoy_only', built, [relayNote(nt, 1)], { commitHex: c.hex });
  assert.ok(r.wholeTx); assert.equal(r.burned[0], null); assert.equal(r.checks, 1);
});

t('a decoy in front of the owner envelope: the owner envelope burns the note, to its own destination', () => {
  const nt = note('noteA', { vout: 1 });
  const decoy = forgedBurn(nt, key('attacker'), dest('attacker'));
  const plan = E.prepareBurn({ chainBinding: CB, burns: [{ note: nt, rawDest: true, dest: dest('A') }], carrierPriv: CARRIER, aux: AUX });
  const c = commitTx([decoy, plan.items[0].commit], 'fund-d2');
  remember(c);
  const built = E.assembleTx({ inputs: [rawIn.carrier({ txid: c.txid, vout: 0 }, decoy, key('attacker-carrier')), rawIn.carrier({ txid: c.txid, vout: 1 }, plan.items[0].commit), rawIn.note(nt)], outputs: [{ value: 1000, script: CHANGE }], aux: AUX });
  checkWitnesses(built, known);
  const r = burnVector('burn_decoy_then_owner', built, [relayNote(nt, 2)], { commitHex: c.hex });
  assert.equal(hx(r.burned[0]), hx(dest('A'))); assert.equal(r.checks, 2);
});

t('the relay reads at most 16 burn envelopes for this deployment: ones that name no spent note count too', () => {
  const nt = note('noteA', { vout: 1 });
  const stranger = note('capStranger', { vout: 3 });
  const plan = E.prepareBurn({ chainBinding: CB, burns: [{ note: nt, rawDest: true, dest: dest('cap') }], carrierPriv: CARRIER, aux: AUX });
  // `junk` carriers whose envelopes name this deployment and a note the transaction does not spend, then the owner's carrier, then the note
  const run = (junk) => {
    const decoys = Array.from({ length: junk }, (_, i) => forgedBurn(stranger, key('attacker'), dest(`cap-${i}`)));
    const c = commitTx([...decoys, plan.items[0].commit], `fund-cap-${junk}`);
    remember(c);
    const inputs = [
      ...decoys.map((d, i) => rawIn.carrier({ txid: c.txid, vout: i }, d, key('attacker-carrier'))),
      rawIn.carrier({ txid: c.txid, vout: junk }, plan.items[0].commit),
      rawIn.note(nt),
    ];
    const built = E.assembleTx({ inputs, outputs: [{ value: 546, script: CHANGE }], aux: AUX });
    return E.relayBurns(built.raw, [relayNote(nt, junk + 1)], CB);
  };
  const under = run(E.MAX_BURN_NOTES - 1);
  assert.equal(hx(under.burned[0]), hx(dest('cap'))); assert.equal(under.reads, 16); assert.equal(under.checks, 1);
  const over = run(E.MAX_BURN_NOTES);
  assert.equal(over.burned[0], null); assert.equal(over.reads, 16); assert.equal(over.checks, 0);
});

t('negative vector: an owner signature over another outpoint does not burn this one', () => {
  const nt = note('noteA', { vout: 1 });
  const replay = forgedBurn(nt, nt.priv, dest('A'), { vout: 2 });
  const c = commitTx([replay], 'fund-r');
  remember(c);
  const built = E.assembleTx({ inputs: [rawIn.carrier({ txid: c.txid, vout: 0 }, replay, key('attacker-carrier')), rawIn.note(nt)], outputs: [{ value: 546, script: CHANGE }], aux: AUX });
  const r = burnVector('neg_burn_other_outpoint', built, [relayNote(nt, 1)], { commitHex: c.hex });
  assert.equal(r.burned[0], null);
});

t('negative vector: two notes spent, one envelope: one burned, the other retired with nothing recorded', () => {
  const a = note('noteA', { vout: 1 }), b = note('noteB', { amount: 2500n, blinding: 11n, bound: 1 });
  const plan = E.prepareBurn({ chainBinding: CB, burns: [{ note: a, rawDest: true, dest: dest('A') }], carrierPriv: CARRIER, aux: AUX });
  const c = commitTx([plan.items[0].commit], 'fund-1');
  const built = E.assembleTx({ inputs: [rawIn.carrier({ txid: c.txid, vout: 0 }, plan.items[0].commit), rawIn.note(a), rawIn.note(b)], outputs: [{ value: 1000, script: CHANGE }], aux: AUX });
  checkWitnesses(built, known);
  const r = burnVector('neg_burn_two_notes_one_envelope', built, [relayNote(a, 1), relayNote(b, 2)], { commitHex: c.hex });
  assert.equal(hx(r.burned[0]), hx(dest('A'))); assert.equal(r.burned[1], null);
});

t('burn guards: duplicate note, zero destination, foreign key, foreign input, dust and overspend', () => {
  const a = note('noteA', { vout: 1 });
  throwsWith(() => E.prepareBurn({ chainBinding: CB, burns: [{ note: a, rawDest: true, dest: dest('A') }, { note: a, rawDest: true, dest: dest('B') }], carrierPriv: CARRIER, aux: AUX }), /named twice/);
  throwsWith(() => E.prepareBurn({ chainBinding: CB, burns: [{ note: a, rawDest: true, dest: new Uint8Array(32) }], carrierPriv: CARRIER, aux: AUX }), /names a destination/);
  throwsWith(() => E.prepareBurn({ chainBinding: CB, burns: [{ note: { ...a, authKey: E.xonlyOf(key('someone')) }, rawDest: true, dest: dest('A') }], carrierPriv: CARRIER, aux: AUX }), /does not sign for the note/);
  throwsWith(() => E.prepareBurn({ chainBinding: CB, burns: [], carrierPriv: CARRIER }), /at least one note/);
  const plan = E.prepareBurn({ chainBinding: CB, burns: [{ note: a, rawDest: true, dest: dest('A') }], carrierPriv: CARRIER, aux: AUX });
  const c = commitTx(plan.items.map((i) => i.commit), 'fund-1');
  const ops = outpoints(c, 1);
  const out = [{ value: 546, script: CHANGE }];
  throwsWith(() => E.buildBurnReveal(plan, { commitOutpoints: ops, funding: [{ ...fund('fund-x'), spk: E.p2trScript(E.xonlyOf(key('someone'))) }], outputs: out, aux: AUX }), /not held by the key given/);
  throwsWith(() => E.buildBurnReveal(plan, { commitOutpoints: ops, funding: [{ ...fund('fund-x'), type: 'p2pkh' }], outputs: out, aux: AUX }), /p2tr or p2wpkh/);
  throwsWith(() => E.buildBurnReveal(plan, { commitOutpoints: ops, funding: [{ ...fund('fund-x'), txid: a.txid, vout: a.vout }], outputs: out, aux: AUX }), /declared twice/);
  throwsWith(() => E.buildBurnReveal(plan, { commitOutpoints: [], outputs: out, aux: AUX }), /one commit outpoint per burned note/);
  throwsWith(() => E.buildBurnReveal(plan, { commitOutpoints: ops, outputs: [{ value: 100, script: CHANGE }], aux: AUX }), /dust/);
  throwsWith(() => E.buildBurnReveal(plan, { commitOutpoints: ops, outputs: [{ value: 5_000, script: CHANGE }], aux: AUX }), /spend more than the inputs/);
  throwsWith(() => E.buildBurnReveal(plan, { commitOutpoints: ops, outputs: [{ value: 546, script: concatBytes(Uint8Array.of(0x51, 0x20), offCurve) }], aux: AUX }), /not an x-only point/);
  throwsWith(() => E.commitOutput({ payload: plan.items[0].envelope, carrierPriv: CARRIER, value: 100 }), /at least 330/);
  // P2WPKH funding is an own input like any other
  const f = fund('fund-w', 5_000, 'p2wpkh');
  rememberIn(f, f.value, E.p2wpkhScriptOf(f.priv));
  const built = E.buildBurnReveal(plan, { commitOutpoints: ops, funding: [f], outputs: [{ value: 5_000, script: CHANGE }], aux: AUX });
  checkWitnesses(built, known);
  assert.equal(built.tx.inputs[2].witness.length, 2);
});

t('assertOwnInputs refuses a transaction with an input the wallet did not declare', () => {
  const a = note('noteA', { vout: 1 });
  const plan = E.prepareBurn({ chainBinding: CB, burns: [{ note: a, rawDest: true, dest: dest('A') }], carrierPriv: CARRIER, aux: AUX });
  const c = commitTx(plan.items.map((i) => i.commit), 'fund-1');
  const built = E.buildBurnReveal(plan, { commitOutpoints: outpoints(c, 1), outputs: [{ value: 546, script: CHANGE }], aux: AUX });
  E.assertOwnInputs(built.raw, [{ txid: c.txid, vout: 0 }, a]);
  throwsWith(() => E.assertOwnInputs(built.raw, [a]), /not one of the wallet's own/);
});

// ── 0x39 bound flow, on the conserving kernel and range proof of the relay crate's fixture ──

function boundWorld(cb = CB) {
  const asset = hexToBytes(strip(FIXTURE.asset));
  const notes = FIXTURE.inputs.map((i, k) => ({ txid: E.displayTxid(hexToBytes(strip(i.txid))), vout: i.vout, value: 546, priv: key(`bnote${k}`), asset, commitment: hexToBytes(strip(i.commitment)), bound: 1 })).map((n) => ({ ...n, leaf: leafOf(n, cb) }));
  const outs = FIXTURE.outsCompressed.map((c) => hexToBytes(strip(c)));
  const rp = hexToBytes(strip(FIXTURE.rangeProof));
  const body = concatBytes(Uint8Array.of(0x39), cb, asset, hexToBytes(strip(FIXTURE.kernelSig)), Uint8Array.of(outs.length), ...outs.map((c) => concatBytes(c, new Uint8Array(8))), Uint8Array.of(rp.length & 0xff, rp.length >> 8), rp);
  return { asset, notes, outs, body, outKeys: [E.xonlyOf(key('out0')), E.xonlyOf(key('out1'))] };
}
const boundVectors = [];
function boundVector(name, built, w, extra = {}) {
  const rns = w.notes.map((nt, i) => ({ ...relayNote(nt, 1 + i) }));
  const v = E.relayBound(built.raw, rns, CB);
  boundVectors.push({
    name, txid: built.txid, hex: built.hex, ...txJson(built.raw), notes: rns.map((r, i) => ({ ...noteJson(r), commitment: hx(w.notes[i].commitment) })),
    ruleWithoutKernel: v.ok, outputKeys: v.ok ? v.outputKeys.map(hx) : null, ...extra,
  });
  return v;
}

t('a bound transfer of two notes: carrier at vin 0, notes at vin 1-2, P2TR outputs at vout 0-1; the relay rule holds', () => {
  const w = boundWorld();
  const plan = E.prepareBound({ chainBinding: CB, body: w.body, notes: w.notes, outputKeys: w.outKeys, carrierPriv: CARRIER, aux: AUX });
  const c = commitTx([plan.commit], 'fund-b');
  remember(c); w.notes.forEach(rememberNote);
  const built = E.buildBoundReveal(plan, { commitOutpoint: { txid: c.txid, vout: 0 }, outputs: [{ value: 600, script: CHANGE }], aux: AUX });
  checkWitnesses(built, known);
  assert.deepEqual(built.noteVins, [1, 2]);
  const v = boundVector('bound_two', built, w, { commitHex: c.hex });
  assert.ok(v.ok); assert.deepEqual(v.outputKeys.map(hx), w.outKeys.map(hx));
  assert.equal(hx(E.extractTaprootEnvelope(built.raw)), hx(plan.envelope));
});

t('negative vector: a bound transfer whose second note signs ANYONECANPAY onboards nothing', () => {
  const w = boundWorld();
  const plan = E.prepareBound({ chainBinding: CB, body: w.body, notes: w.notes, outputKeys: w.outKeys, carrierPriv: CARRIER, aux: AUX });
  const c = commitTx([plan.commit], 'fund-b');
  const built = E.assembleTx({ inputs: [rawIn.carrier({ txid: c.txid, vout: 0 }, plan.commit), rawIn.note(w.notes[0]), rawIn.note(w.notes[1], 0x81)], outputs: [...w.outKeys.map((k) => ({ value: 330, script: E.p2trScript(k) })), { value: 600, script: CHANGE }], aux: AUX });
  checkWitnesses(built, known);
  assert.equal(boundVector('neg_bound_anyonecanpay', built, w, { commitHex: c.hex }).ok, false);
  throwsWith(() => E.buildBoundReveal(plan, { commitOutpoint: { txid: c.txid, vout: 0 }, outputs: [{ value: 600, script: CHANGE }], sighash: 0x81, aux: AUX }), /SIGHASH_DEFAULT or SIGHASH_ALL only/);
});

t('negative vector: a bound envelope signed by a key that owns neither note onboards nothing', () => {
  const w = boundWorld();
  const forged = E.prepareBound({ chainBinding: CB, body: w.body, notes: w.notes.map((nt) => withLeaf({ ...nt, priv: key('attacker') })), outputKeys: w.outKeys, carrierPriv: CARRIER, aux: AUX });
  const c = commitTx([forged.commit], 'fund-bf');
  remember(c);
  const built = E.assembleTx({ inputs: [rawIn.carrier({ txid: c.txid, vout: 0 }, forged.commit), rawIn.note(w.notes[0]), rawIn.note(w.notes[1])], outputs: [...w.outKeys.map((k) => ({ value: 330, script: E.p2trScript(k) })), { value: 600, script: CHANGE }], aux: AUX });
  checkWitnesses(built, known);
  assert.equal(boundVector('neg_bound_foreign_signer', built, w, { commitHex: c.hex }).ok, false);
});

t('negative vector: a bound transfer with a non-P2TR canonical output onboards nothing', () => {
  const w = boundWorld();
  const plan = E.prepareBound({ chainBinding: CB, body: w.body, notes: w.notes, outputKeys: w.outKeys, carrierPriv: CARRIER, aux: AUX });
  const c = commitTx([plan.commit], 'fund-b');
  const built = E.assembleTx({ inputs: [rawIn.carrier({ txid: c.txid, vout: 0 }, plan.commit), rawIn.note(w.notes[0]), rawIn.note(w.notes[1])], outputs: [{ value: 330, script: E.p2trScript(w.outKeys[0]) }, { value: 600, script: E.p2wpkhScriptOf(key('out1')) }], aux: AUX });
  assert.equal(boundVector('neg_bound_output_not_p2tr', built, w, { commitHex: c.hex }).ok, false);
});

t('bound guards: off-curve or zero output key, key count, signed body, other target, other asset, no notes, non-BP+ range proof', () => {
  const w = boundWorld();
  const base = { chainBinding: CB, body: w.body, notes: w.notes, outputKeys: w.outKeys, carrierPriv: CARRIER, aux: AUX };
  throwsWith(() => E.prepareBound({ ...base, outputKeys: [w.outKeys[0], offCurve] }), /not an x-only point/);
  throwsWith(() => E.prepareBound({ ...base, outputKeys: [w.outKeys[0], new Uint8Array(32)] }), /not an x-only point/);
  throwsWith(() => E.prepareBound({ ...base, outputKeys: [w.outKeys[0]] }), /one output key per output commitment/);
  throwsWith(() => E.prepareBound({ ...base, body: concatBytes(w.body, new Uint8Array(64)) }), /already carries signatures/);
  throwsWith(() => E.prepareBound({ ...base, body: boundWorld(keccak_256(enc.encode('other'))).body }), /another deployment/);
  throwsWith(() => E.prepareBound({ ...base, notes: [withLeaf({ ...w.notes[0], asset: ASSET }), w.notes[1]] }), /of the transfer asset/);
  throwsWith(() => E.prepareBound({ ...base, notes: [] }), /at least one note/);
  throwsWith(() => E.prepareBound({ ...base, notes: [w.notes[0], w.notes[0]] }), /named twice/);
  throwsWith(() => E.prepareBound({ ...base, body: w.body.slice(0, 100) }), /not a 0x39 envelope body/);
  assert.equal(E.bppProofLen(2), 657); assert.equal(E.bppProofLen(1), 591); assert.equal(E.bppProofLen(8), 789);
  const classic = (() => { const b = w.body.slice(0, w.body.length - 2 - 657); const rp = new Uint8Array(658); return concatBytes(b, Uint8Array.of(658 & 0xff, 658 >> 8), rp); })();
  throwsWith(() => E.prepareBound({ ...base, body: classic }), /not a Bulletproofs\+ proof/);
});

t('the conservation check is the relay crate\'s verdict on each of its differential vectors', () => {
  const all = JSON.parse(readFileSync(new URL('../contracts/sp1/pool-s/fixtures/cxfer_conservation_diff.json', import.meta.url))).vectors;
  assert.equal(all.length, 10);
  for (const v of all) {
    const notes = v.inputs.map((i) => { let xy = null; try { xy = E.commitmentXY(hexToBytes(strip(i.commitment))); } catch {} return { txidRaw: hexToBytes(strip(i.txid)), vout: i.vout, cx: xy?.cx ?? new Uint8Array(32), cy: xy?.cy ?? new Uint8Array(32) }; });
    const got = E.boundConserves({ asset: hexToBytes(strip(v.asset)), notes, commitments: v.outsCompressed.map((c) => hexToBytes(strip(c))), rangeProof: hexToBytes(strip(v.rangeProof)), kernelSig: hexToBytes(strip(v.kernelSig)) });
    assert.equal(got, v.jsVerdict, v.name);
  }
  assert.deepEqual(all.filter((v) => v.jsVerdict).map((v) => v.name), ['conserving_m2', 'conserving_m1']);
});

t('a 0x39 body that does not conserve over the notes it is planned with is refused before a commit output is made', () => {
  const w = boundWorld();
  const base = { chainBinding: CB, body: w.body, notes: w.notes, outputKeys: w.outKeys, carrierPriv: CARRIER, aux: AUX };
  E.prepareBound(base);
  // the kernel is over the spent outpoints in input order: the notes the other way round do not conserve
  throwsWith(() => E.prepareBound({ ...base, notes: [w.notes[1], w.notes[0]] }), /does not conserve/);
  // a note of another commitment
  throwsWith(() => E.prepareBound({ ...base, notes: [w.notes[0], withLeaf({ ...w.notes[1], commitment: comp(5n, 9n) })] }), /does not conserve/);
  // one bit of the kernel signature, and one bit of the range proof
  const flip = (at) => { const b = w.body.slice(); b[at] ^= 1; return b; };
  throwsWith(() => E.prepareBound({ ...base, body: flip(65 + 40) }), /does not conserve/);
  throwsWith(() => E.prepareBound({ ...base, body: flip(w.body.length - 10) }), /does not conserve/);
  // one more spent note than the kernel is over: what a live note planted among the inputs amounts to
  throwsWith(() => E.prepareBound({ ...base, notes: [...w.notes, { ...w.notes[0], txid: txidOf('one-more') }] }), /does not conserve/);
});

t('a bound reveal is funded from P2WPKH coins, or from a P2TR coin given as clean', () => {
  const w = boundWorld();
  const plan = E.prepareBound({ chainBinding: CB, body: w.body, notes: w.notes, outputKeys: w.outKeys, carrierPriv: CARRIER, aux: AUX });
  const c = commitTx([plan.commit], 'fund-b-rule');
  const at = { commitOutpoint: { txid: c.txid, vout: 0 }, outputs: [{ value: 600, script: CHANGE }], aux: AUX };
  const tr = { ...fund('fee-tr', 5_000), clean: undefined }, wpkh = fund('fee-wpkh', 5_000, 'p2wpkh');
  // a P2TR coin may be a live note somebody homed on the wallet's key: the relay would then retire every note of the transfer
  throwsWith(() => E.buildBoundReveal(plan, { ...at, funding: [tr] }), /funded from P2WPKH coins/);
  throwsWith(() => E.buildBoundReveal(plan, { ...at, funding: [wpkh, { ...tr, type: undefined }] }), /funded from P2WPKH coins/);
  throwsWith(() => E.buildBoundReveal(plan, { ...at, funding: [{ ...tr, clean: 1 }] }), /funded from P2WPKH coins/);
  assert.equal(E.buildBoundReveal(plan, { ...at, funding: [wpkh] }).tx.inputs.length, 4);
  assert.equal(E.buildBoundReveal(plan, { ...at, funding: [{ ...tr, clean: true }] }).tx.inputs.length, 4);
});

t('funding rule: the commit, the burn reveal and the mint reveal take a P2WPKH coin or a P2TR coin given as clean, and no other', () => {
  // a P2TR coin may be a live note (one somebody planted, or the wallet's own): spent as funding it is retired with nothing recorded
  const planted = { ...fund('fee-planted', 5_000), clean: undefined }, wpkh = fund('fee-w2', 5_000, 'p2wpkh');
  const plan = E.prepareBurn({ chainBinding: CB, burns: [{ note: note('fundrule'), rawDest: true, dest: dest('F') }], carrierPriv: CARRIER, aux: AUX });
  throwsWith(() => E.buildCommitTx({ commits: [plan.items[0].commit], funding: [planted], aux: AUX }), /a commit transaction is funded from P2WPKH coins/);
  const c = commitTx([plan.items[0].commit], 'fund-rule');
  const at = { commitOutpoints: outpoints(c, 1), outputs: [{ value: 546, script: CHANGE }], aux: AUX };
  throwsWith(() => E.buildBurnReveal(plan, { ...at, funding: [planted] }), /a burn reveal is funded from P2WPKH coins/);
  throwsWith(() => E.buildBurnReveal(plan, { ...at, funding: [wpkh, { ...planted, clean: 'yes' }] }), /a burn reveal is funded from P2WPKH coins/);
  assert.equal(E.buildBurnReveal(plan, { ...at, funding: [wpkh] }).tx.inputs.length, 3);
  assert.equal(E.buildBurnReveal(plan, { ...at, funding: [{ ...planted, clean: true }] }).tx.inputs.length, 3);
  const mp = E.prepareCrossoutMint({ asset: ASSET, claimId: keccak_256(enc.encode('v2-wire/claim-fund-rule')), units: 1_000n, destKey: E.xonlyOf(key('minter')), carrierPriv: CARRIER });
  const mc = commitTx([mp.commit], 'fund-rule-m');
  throwsWith(() => E.buildCrossoutMintReveal(mp, { commitOutpoint: { txid: mc.txid, vout: 0 }, funding: [planted], aux: AUX, admission: ADMITTED }), /a mint reveal is funded from P2WPKH coins/);
});

t('a live note comes with its leaf: none, or the leaf of another asset or bound, is refused', () => {
  const nt = note('leafrule');
  const { leaf, ...bare } = nt;
  const burn = (n) => E.prepareBurn({ chainBinding: CB, burns: [{ note: n, rawDest: true, dest: dest('L') }], carrierPriv: CARRIER, aux: AUX });
  throwsWith(() => burn(bare), /comes with the leaf it was found under/);
  // the pool's asset id in place of the gate's bridge id, or the wrong bound: every check made from the same fields would pass
  throwsWith(() => burn({ ...nt, asset: keccak_256(enc.encode('v2-wire/pool-asset')) }), /not the leaf it was found under/);
  throwsWith(() => burn({ ...nt, bound: 1 }), /not the leaf it was found under/);
  burn(nt);
});

t('a mint destination takes the memo as bytes: empty or 1,152 of them, and a hash only beside its memo', () => {
  // the mint guest proves a burn whatever its memo hash; the pool then refuses a memo of any other length and the batch reverts
  const base = { inner: 5n, unitsOut: 9n };
  const none = E.gateDestCommitment(base);
  assert.equal(hx(E.gateDestCommitment({ ...base, memo: new Uint8Array(0) })), hx(none));
  assert.equal(hx(E.gateDestCommitment({ ...base, memoHash: keccak_256(new Uint8Array()) })), hx(none));
  const memo = new Uint8Array(E.GATE_MEMO_BYTES).fill(7);
  const withMemo = E.gateDestCommitment({ ...base, memo });
  assert.notEqual(hx(withMemo), hx(none));
  assert.equal(hx(E.gateDestCommitment({ ...base, memo, memoHash: keccak_256(memo) })), hx(withMemo));
  const be = (v, n) => { const o = new Uint8Array(n); for (let i = n - 1; i >= 0; i--) { o[i] = Number(v & 0xffn); v >>= 8n; } return o; };
  assert.equal(hx(withMemo), hx(keccak_256(concatBytes(enc.encode('tacit-gate-dest-v3'), be(5n, 32), be(9n, 8), keccak_256(memo), new Uint8Array(20)))));
  throwsWith(() => E.gateDestCommitment({ ...base, memo: new Uint8Array(18) }), /a memo is empty or 1152 bytes/);
  throwsWith(() => E.gateDestCommitment({ ...base, memoHash: new Uint8Array(32) }), /can never be paid out/);
  throwsWith(() => E.gateDestCommitment({ ...base, memoHash: keccak_256(memo) }), /can never be paid out/);
  throwsWith(() => E.gateDestCommitment({ ...base, memo, memoHash: keccak_256(new Uint8Array()) }), /can never be paid out/);
});

// ── 0x6F cross-out mint flow ──

const mintVectors = [];
function mintVector(name, built, plan, extra = {}) {
  mintVectors.push({ name, txid: built.txid, hex: built.hex, ...txJson(built.raw), asset: hx(plan.asset), claimId: hx(plan.claimId), units: plan.units.toString(), cx: hx(plan.cx), cy: hx(plan.cy), destKey: hx(plan.destKey), destCommitment: hx(plan.leaf), ...extra });
}
const mintPlan = (over = {}) => E.prepareCrossoutMint({ asset: ASSET, claimId: keccak_256(enc.encode('v2-wire/claim')), units: 123_456_789n, destKey: E.xonlyOf(key('minter')), carrierPriv: CARRIER, ...over });

t('a cross-out mint: envelope on vin 0, the note at vout 0 to the cross-out key', () => {
  const plan0 = mintPlan();
  const plan = mintPlan({ destCommitment: plan0.leaf });
  const c = commitTx([plan.commit], 'fund-m');
  remember(c); rememberIn(fund('fund-mf', 3_000), 3_000, E.p2trScript(E.xonlyOf(key('fund-mf'))));
  const built = E.buildCrossoutMintReveal(plan, { commitOutpoint: { txid: c.txid, vout: 0 }, funding: [fund('fund-mf', 3_000)], outputs: [{ value: 2_000, script: CHANGE }], aux: AUX, admission: ADMITTED });
  checkWitnesses(built, known);
  assert.equal(hx(E.p2trKeyOf(built.tx.outputs[0].script)), hx(E.xonlyOf(key('minter'))));
  mintVector('mint', built, plan, { commitHex: c.hex, output0Key: hx(E.xonlyOf(key('minter'))) });
});

t('negative vector: a 0x6F on input 1 is not read; one whose output 0 is not P2TR homes no note', () => {
  const plan = mintPlan();
  const c = commitTx([plan.commit], 'fund-m');
  const f = fund('fund-mf', 3_000);
  const fIn = { txid: f.txid, vout: 0, value: f.value, spk: E.p2trScript(E.xonlyOf(f.priv)), role: 'funding', type: 'p2tr', priv: f.priv, sighash: 0 };
  const onInput1 = E.assembleTx({ inputs: [fIn, rawIn.carrier({ txid: c.txid, vout: 0 }, plan.commit)], outputs: [{ value: 330, script: E.p2trScript(plan.destKey) }, { value: 2_000, script: CHANGE }], aux: AUX });
  checkWitnesses(onInput1, known);
  assert.equal(E.extractTaprootEnvelope(onInput1.raw), null);
  mintVector('neg_mint_on_input1', onInput1, plan, { commitHex: c.hex, output0Key: hx(plan.destKey) });
  const notP2tr = E.assembleTx({ inputs: [rawIn.carrier({ txid: c.txid, vout: 0 }, plan.commit), fIn], outputs: [{ value: 330, script: E.p2wpkhScriptOf(key('minter')) }, { value: 2_000, script: CHANGE }], aux: AUX });
  mintVector('neg_mint_output0_not_p2tr', notP2tr, plan, { commitHex: c.hex, output0Key: null });
});

t('mint guards: off-curve key, another note in the gate log, zero or oversized units', () => {
  throwsWith(() => mintPlan({ destKey: offCurve }), /not an x-only point/);
  throwsWith(() => mintPlan({ destCommitment: mintPlan({ units: 5n }).leaf }), /names another note/);
  throwsWith(() => mintPlan({ destCommitment: mintPlan({ destKey: E.xonlyOf(key('other')) }).leaf }), /names another note/);
  throwsWith(() => mintPlan({ units: 0n }), /non-zero 64-bit/);
  throwsWith(() => mintPlan({ units: 1n << 64n }), /non-zero 64-bit/);
});

// ── the relay's readers, mirrored ──

t('the readers mirror the crate: input-0 envelope, every envelope, whole-tx note inputs', () => {
  const v = burnVectors.find((x) => x.name === 'burn_decoy_then_owner');
  const raw = hexToBytes(v.hex);
  assert.equal(E.taprootEnvelopes(raw).length, 2);
  assert.equal(E.extractTaprootEnvelope(raw).length, 225);
  assert.ok(E.noteInputsSignWholeTx(raw, [2]));
  assert.ok(!E.noteInputsSignWholeTx(raw, [0]), 'a script-path input is not a whole-tx key-path note input');
  assert.ok(!E.noteInputsSignWholeTx(raw, [2, 2]), 'vins strictly ascending');
  assert.ok(!E.noteInputsSignWholeTx(raw, [3]), 'a vin past the inputs');
});

// ── the cross-language vectors ──

const OUT = fileURLToPath(new URL('../contracts/sp1/pool-s/cxfer-core/tests/v2_wire/', import.meta.url));
const files = {
  'burn.json': { chainId: CHAIN_ID.toString(), gate: GATE, chainBinding: hx(CB), vectors: burnVectors },
  'bound.json': { chainId: CHAIN_ID.toString(), gate: GATE, chainBinding: hx(CB), asset: hx(hexToBytes(strip(FIXTURE.asset))), kernelSig: strip(FIXTURE.kernelSig), rangeProof: strip(FIXTURE.rangeProof), outsCompressed: FIXTURE.outsCompressed.map(strip), vectors: boundVectors },
  'mint.json': { chainId: CHAIN_ID.toString(), gate: GATE, chainBinding: hx(CB), vectors: mintVectors },
};
t('the cross-language vectors match the committed files', () => {
  for (const [f, body] of Object.entries(files)) {
    const text = JSON.stringify(body, null, 1) + '\n';
    const path = join(OUT, f);
    if (process.env.V2_WIRE_WRITE) { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, text); continue; }
    assert.equal(readFileSync(path, 'utf8'), text, `${f} is stale: run with V2_WIRE_WRITE=1`);
  }
});

console.log(`# ${n} passed`);
