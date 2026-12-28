// Exit data the chain cannot check. A spend's exitData is bound by its proof, so once it is sent nobody can change it, and the contract that
// takes it (the bridge gate, the txBTC adapter, the escrow) cannot tell a value that can be opened from one that cannot. Each case below is
// one such value: the wallet builds it itself (wallet.js crossOut and redeemToBitcoin, exits.js, btc-envelopes.js) and takes none by hand,
// and a value that could never be opened is refused before anything is proven. The contract's and the guest's rules are quoted from the
// source and modelled in a line each; no contract and no guest runs here. The known answers are made outside this code: Python's hashlib,
// Foundry's `cast keccak`, and the gate program's own fixture.
//   node tests/wallet-audit/exit-data.test.mjs
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { sha256, keccak_256, concatBytes, bytesToHex as hex, hexToBytes } from '../../dapp/vendor/tacit-deps.min.js';
import { pedersenCommit } from '../../dapp/bulletproofs.js';
import { poolKeys } from '../../dapp/pool-v2/keys.js';
import { createPoolV2Wallet } from '../../dapp/pool-v2/wallet.js';
import { exitData, decodeTxCall, decodeSwapShield, txCall, selector, VIEW, SEL } from '../../dapp/pool-v2/abi.js';
import { ASSET, R, innerOf, toBytes } from '../../dapp/pool-v2/model.js';
import { seal, open } from '../../dapp/pool-v2/memo.js';
import { ethFirstLockExit, ETH_FIRST_MIN_SECS, taxisStatementV2, readTaxisStatementV2, taxisRedeemKey, taxisRedeemExit, crossoutMintReasons } from '../../dapp/pool-v2/exits.js';
import * as E from '../../dapp/pool-v2/btc-envelopes.js';
import { fakeChain, stubProve, stubRelay, RELAYER, ETH, w32, t, done } from './harness.mjs';

const enc = (s) => new TextEncoder().encode(s);
const CHAIN = 11155111n, POOL = '0x' + '79'.repeat(20), GATE = '0x' + '9a'.repeat(20), ADAPTER = '0x' + '90'.repeat(20), ESCROW = '0x' + '46'.repeat(20);
const key = (label) => sha256(enc(`wallet-audit/${label}`));
const rejects = (p, re) => assert.rejects(p, (e) => { assert.match(String(e.message), re); return true; });

/** A wallet holding one note of `units` (its deposit 0), read from a pool's log; `shown` is what its confirmation was given. */
async function walletWith(units, asset = ETH, fee = 1000n, more = {}) {
  const chain = fakeChain(), relay = stubRelay({ fee }), root = new Uint8Array(32).fill(5), shown = [];
  chain.views = new Map();
  const keys = poolKeys(root, { chainId: CHAIN, pool: POOL });
  chain.shield(5n, units, keys.depositInner(0), asset);
  const w = createPoolV2Wallet({ root, chainId: CHAIN, pool: POOL, deployBlock: 3n, rpc: chain.rpc, relay, prove: stubProve, relayers: [RELAYER], layout: 'bls',
    confirm: async (x) => { shown.push(x); return true; }, txbtc: { asset: ASSET.TXBTC }, ...more });
  await w.sync();
  assert.equal(w.balance(asset), units);
  return { w, chain, relay, keys, root, shown };
}
const nothingSent = ({ w, relay }, units, asset = ETH) => { assert.equal(relay.sent.length, 0, 'nothing was sent'); assert.equal(w.balance(asset), units, 'and the note is still there'); };

// ── BridgeGate.crossOut: destCommitment ──
// BridgeGate.bridgeIdFor (contracts/poolv2/src/BridgeGate.sol:308): sha256("tacit-evm-token-v2" ‖ uint64 chain id ‖ gate ‖ token), ETH being token 0.
const u64be = (v) => hexToBytes(BigInt(v).toString(16).padStart(16, '0'));
const bridgeId = sha256(concatBytes(enc('tacit-evm-token-v2'), u64be(CHAIN), hexToBytes(GATE.slice(2)), new Uint8Array(20)));
// crossOut's own checks on what the proof binds (BridgeGate.sol crossOut): the gate is recipient and caller, the exit is not zero, exitData is
// 32 non-zero bytes. Its other checks (the lane's age) do not read the destination. "There is no way back: escrow leaves only
// through bridgeMint, and nothing on chain can check that destCommitment is the leaf the mint guest requires" (BridgeGate.sol:319-321).
const gateTakes = (tx) => tx.recipient === GATE && tx.caller === GATE && tx.exit !== 0n && tx.exitData.length === 32 && tx.exitData.some((b) => b);
// The mint guest's rule (contracts/sp1/pool-s/cxfer-core/src/gate_scan.rs fold_crossout): a 0x6F mint folds only for a cross-out whose
// destination is btc_note_leaf(bridge id, units*H with no blinding, the mint's output 0 key), that key a point of the curve.
const leafFor = (asset, units, k) => { const { cx, cy } = E.crossoutCommitment(units); return E.btcNoteLeaf(asset, cx, cy, k); };
const mintable = (dest, units, k) => E.isValidXonly(k) && hex(leafFor(bridgeId, units, k)) === hex(dest);
// What the chain answers before a cross-out. The gate takes every asset the pool lists and makes the asset's id from the pool's token for
// it (BridgeGate.sol crossOut: POOL.tokenOf, bridgeIdFor), so the wallet reads two things: the pool's token of the asset
// (ShieldedPoolV2.tokenOf: reverts for an asset it does not list) and the gate's id for that token (BridgeGate.bridgeIdFor).
const ZERO_TOKEN = '0x' + '00'.repeat(20);
// The gate's header relay and the last Bitcoin block it reflected, which the relay still holds on its chain unless a test says otherwise.
const RELAY = '0x' + '4e'.repeat(20), LAST = '5a'.repeat(32);
const lists = (chain, asset, id, { token = ZERO_TOKEN, gate = GATE, since = 12345n } = {}) => {
  const idHex = typeof id === 'string' ? id : hex(id);
  chain.views.set(`${POOL}:${SEL.tokenOf}${w32(asset)}`, w32(BigInt(token)));
  chain.views.set(`${gate}:${VIEW.bridgeIdFor}${w32(BigInt(token))}`, idHex);
  chain.views.set(`${gate}:${VIEW.headerRelay}`, w32(BigInt(RELAY)));
  chain.views.set(`${gate}:${VIEW.lastReflectionBlockHash}`, LAST);
  chain.views.set(`${RELAY}:${VIEW.canonicalSince}${LAST}`, w32(since));
};
// the wallet's probe of the gate: a `crossOut` that names the gate as recipient and caller and nothing else
const NONE = new Uint8Array();
const PROBE = txCall('crossOut', { root: 0n, asset: 0n, nf: [0n, 0n], out: [0n, 0n], recipient: GATE, exit: 0n, relayer: '0x' + '00'.repeat(20), fee: 0n, caller: GATE,
  proof: NONE, memo0: NONE, memo1: NONE, exitData: NONE }).slice(2);
const answers = (chain, sig) => chain.views.set(`${GATE}:${PROBE}`, sig && { revert: '0x' + selector(sig) });

const btcPriv = key('my bitcoin key'), destKey = E.xonlyOf(btcPriv);
// a key that is not the wallet's own is taken only beside its holder's signature for the chain, pool and gate (wallet.js crossOut,
// btc-envelopes.js crossoutKeyHeld; tests/wallet-audit/crossout-key.test.mjs holds that rule): the person here holds this one
const proofAt = (gate) => E.crossoutKeyProof({ chainId: CHAIN, pool: POOL, gate, priv: btcPriv });
const destProof = proofAt(GATE);
let offCurve = null;
for (let i = 1; !offCurve; i++) { const x = new Uint8Array(32); x[31] = i; if (!E.isValidXonly(x)) offCurve = x; }
const UNITS = 5_000_000n; // 0.05 ETH

await t('the gate\'s bridge id is the contract\'s, against answers made outside this code', async () => {
  // python3: hashlib.sha256(b'tacit-evm-token-v2' + struct.pack('>Q', chain) + gate + token)
  assert.equal(hex(E.gateBridgeId(11155111n, GATE)), '9fc9a82b47d652b7f8ef25b0e545c6933a93f893ad467518e8cc4eaef969e090');
  assert.equal(hex(E.gateBridgeId(1, GATE, '0x595a87f1d67b0399dc5e11d8e1e6f16e53a620db')), '1e180fc40c6714e73f9a0255bdd9ca40d8c17dead913724ee285497bef3c0ae9');
  // and Node's own sha256 over the same layout
  const node = (chain, gate, token) => createHash('sha256').update(Buffer.concat([Buffer.from('tacit-evm-token-v2'), Buffer.from(u64be(chain)), Buffer.from(gate.slice(2), 'hex'), Buffer.from(token.slice(2), 'hex')])).digest('hex');
  for (const [c, g, k] of [[1n, GATE, '0x' + '00'.repeat(20)], [8453n, '0x' + 'c3'.repeat(20), '0x' + 'ee'.repeat(20)]]) assert.equal(hex(E.gateBridgeId(c, g, k)), node(c, g, k));
  assert.equal(hex(E.gateBridgeId(CHAIN, GATE)), hex(bridgeId));
  assert.throws(() => E.gateBridgeId(0, GATE), /chain id/);
  // the chain binding takes the same chain ids: a larger one would be cut to 64 bits and bind another chain
  assert.throws(() => E.gateChainBinding(0, GATE), /chain id/);
  assert.throws(() => E.gateChainBinding(1n << 64n, GATE), /chain id/);
  assert.throws(() => E.gateChainBinding((1n << 64n) + 1n, GATE), /chain id/);
  assert.notEqual(hex(E.gateChainBinding(1n, GATE)), hex(E.gateChainBinding(2n, GATE)));
  // the destination is the leaf the mint plans for, the one the relay crate's vectors check (tests/pool-v2-btc-envelopes.test.mjs)
  const plan = E.prepareCrossoutMint({ asset: bridgeId, claimId: key('claim'), units: UNITS, destKey, carrierPriv: key('carrier') });
  assert.equal(hex(E.crossoutDest({ bridgeId, units: UNITS, destKey })), hex(plan.leaf));
  assert.throws(() => E.crossoutDest({ bridgeId, units: UNITS, destKey: offCurve }), /not an x-only point/);
  assert.throws(() => E.crossoutDest({ bridgeId, units: 0n, destKey }), /units/);
  assert.throws(() => E.crossoutDest({ bridgeId, units: 1n << 64n, destKey }), /units/);
});

await t('cross-out: the wallet works the destination out, and what it sends can be minted', async () => {
  const x = await walletWith(UNITS + 1000n);
  lists(x.chain, ETH, bridgeId);
  const sent = await x.w.crossOut({ gate: GATE, units: UNITS, destKey, destProof });
  assert.equal(sent.state, 'queued'); assert.equal(x.relay.sent.length, 1); assert.equal(x.relay.sent[0].to, GATE);
  const { fn, tx } = decodeTxCall(x.relay.sent[0].data);
  assert.equal(fn, 'crossOut'); assert.ok(gateTakes(tx)); assert.equal(tx.exit, UNITS); assert.equal(tx.asset, ETH);
  assert.ok(mintable(tx.exitData, tx.exit, destKey), 'the destination is the leaf of the note the mint makes for these units and this key');
  E.prepareCrossoutMint({ asset: bridgeId, claimId: key('claim'), units: tx.exit, destKey, destCommitment: tx.exitData, carrierPriv: key('carrier') });
  // the person was shown the Bitcoin key the proof binds, beside the gate the exit goes into
  assert.equal(x.shown.length, 1); assert.equal(x.shown[0].bitcoinKey, hex(destKey)); assert.equal(x.shown[0].recipient, GATE); assert.equal(x.shown[0].fn, 'crossOut');
  // the reads name the pool's asset, the gate's token id and the gate's last reflected block, nothing of the wallet's
  assert.deepEqual(x.chain.viewed, [`${POOL}:${SEL.tokenOf}${w32(ETH)}`, `${GATE}:${VIEW.bridgeIdFor}${w32(0n)}`,
    `${GATE}:${VIEW.headerRelay}`, `${GATE}:${VIEW.lastReflectionBlockHash}`, `${RELAY}:${VIEW.canonicalSince}${LAST}`, `${GATE}:${PROBE}`]);
  // sent from the person's own account, the same destination
  const y = await walletWith(UNITS);
  lists(y.chain, ETH, bridgeId);
  const own = await y.w.crossOut({ gate: GATE, units: UNITS, destKey, destProof, self: { from: '0x' + '51'.repeat(20) } });
  assert.ok(own.self); assert.equal(own.call.to, GATE);
  assert.ok(mintable(decodeTxCall(own.call.data).tx.exitData, UNITS, destKey));
});

const WRONG = [
  ['the Bitcoin key itself, as "the Bitcoin-side destination"', () => destKey],
  ['the pool\'s asset id in place of the gate\'s bridge id', () => leafFor(hexToBytes(w32(ETH)), UNITS, destKey)],
  ['the amount in wei, not in units', () => leafFor(bridgeId, UNITS * 10n ** 10n, destKey)],
  ['a 32-byte value that is no point of the curve as the key (a script hash, say)', () => leafFor(bridgeId, UNITS, offCurve)],
  ['the right destination, built by hand', () => leafFor(bridgeId, UNITS, destKey)],
];
for (const [what, make] of WRONG) {
  await t(`cross-out: a destination given by hand is not taken (${what})`, async () => {
    const x = await walletWith(UNITS + 1000n);
    lists(x.chain, ETH, bridgeId);
    await rejects(x.w.exitTo({ router: GATE, fn: 'crossOut', asset: ETH, units: UNITS, exitData: exitData.crossOut('0x' + hex(make())) }), /goes through crossOut\(\)/);
    nothingSent(x, UNITS + 1000n); assert.equal(x.shown.length, 0); assert.equal(x.relay.quotes.length, 0);
  });
}


await t('cross-out: a gate that takes none for now says so before anything is proven, to an empty spend that names only it', async () => {
  const x = await walletWith(UNITS + 1000n);
  lists(x.chain, ETH, bridgeId);
  // BridgeGate.crossOut: `if (laneOff || block.number > lastAttestBlock + MAX_LANE_STALE) revert LaneStale();`, then `ZeroUnits`
  answers(x.chain, 'LaneStale()');
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey, destProof }), /taking no cross-outs for now/);
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey, destProof, self: { from: '0x' + '51'.repeat(20) } }), /taking no cross-outs for now/);
  assert.equal(x.shown.length, 0, 'nothing was put to the person');
  nothingSent(x, UNITS + 1000n);
  // open: the probe gets to the gate's next check, and the cross-out goes
  answers(x.chain, 'ZeroUnits()');
  assert.equal((await x.w.crossOut({ gate: GATE, units: UNITS, destKey, destProof })).state, 'queued');
  // a revert with no reason in it is left to the gate; a node that does not answer stops the cross-out, as for every other read
  const y = await walletWith(UNITS + 1000n);
  lists(y.chain, ETH, bridgeId);
  const rpc = y.chain.rpc;
  const z = createPoolV2Wallet({ root: y.root, chainId: CHAIN, pool: POOL, deployBlock: 3n, relay: y.relay, prove: stubProve, relayers: [RELAYER], layout: 'bls',
    rpc: async (m, p) => { if (m === 'eth_call' && p[0].data.slice(2) === PROBE) throw new Error('fetch failed'); return rpc(m, p); } });
  await rejects(z.crossOut({ gate: GATE, units: UNITS, destKey, destProof }), /fetch failed/);
  assert.equal((await y.w.crossOut({ gate: GATE, units: UNITS, destKey, destProof })).state, 'queued'); // the test chain's bare revert
});

await t('cross-out: a key that is no point, a gate with another id, an asset or a token the pool does not have, and a node that does not say, send nothing', async () => {
  const x = await walletWith(UNITS + 1000n);
  lists(x.chain, ETH, bridgeId);
  // a key no one can hold: the mint guest refuses it, so the escrow would stay
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: offCurve }), /not an x-only point/);
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey: hex(destKey).slice(2) }), /32 bytes/);
  await rejects(x.w.crossOut({ gate: GATE, units: 0n, destKey, destProof }), /units/);
  await rejects(x.w.crossOut({ gate: '0x1234', units: UNITS, destKey, destProof }), /not an Ethereum address/);
  // the gate gives ETH another id: this page has the wrong gate for the chain, or the gate is another deployment's. The leaf made
  // for the id worked out here would match no entry the guest folds
  lists(x.chain, ETH, E.gateBridgeId(1n, GATE));
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey, destProof }), /another id than this chain, gate and token give/);
  // an asset the pool does not list (tokenOf reverts UnknownAsset, as the gate's crossOut would): the wallet does not prove for it
  x.chain.views.delete(`${POOL}:${SEL.tokenOf}${w32(ETH)}`);
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey, destProof }), /did not answer as it should/);
  lists(x.chain, ETH, bridgeId);
  // the gate's last reflected Bitcoin block has left the header relay's chain: no batch can follow it, and the gate would still take this
  lists(x.chain, ETH, bridgeId, { since: 0n });
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey, destProof }), /no longer on its header relay's chain/);
  lists(x.chain, ETH, bridgeId);
  x.chain.views.delete(`${RELAY}:${VIEW.canonicalSince}${LAST}`); // a gate whose relay does not answer
  await rejects(x.w.crossOut({ gate: GATE, units: UNITS, destKey, destProof }), /did not answer as it should/);
  lists(x.chain, ETH, bridgeId);
  // a token asset: its token is named, and it has to be the pool's token for the asset (the gate makes the id from that one)
  const TOKEN = '0x595a87f1d67b0399dc5e11d8e1e6f16e53a620db';
  await rejects(x.w.crossOut({ gate: GATE, asset: ASSET.TXBTC, units: UNITS, destKey, destProof, maxFee: 1000n }), /Name this asset's token/);
  lists(x.chain, ASSET.TXBTC, E.gateBridgeId(CHAIN, GATE, TOKEN), { token: TOKEN });
  await rejects(x.w.crossOut({ gate: GATE, asset: ASSET.TXBTC, token: '0x' + '12'.repeat(20), units: UNITS, destKey, destProof, maxFee: 1000n }), /another token than the one named/);
  // ETH's asset named with a token: the pool's token for ETH is the zero address
  await rejects(x.w.crossOut({ gate: GATE, token: TOKEN, units: UNITS, destKey, destProof }), /another token than the one named/);
  // a contract that is no gate (the read reverts), and a node that gives no answer
  await rejects(x.w.crossOut({ gate: '0x' + '9b'.repeat(20), units: UNITS, destKey, destProof: proofAt('0x' + '9b'.repeat(20)) }), /did not answer as it should/);
  const rpc = x.chain.rpc;
  const y = createPoolV2Wallet({ root: x.root, chainId: CHAIN, pool: POOL, deployBlock: 3n, relay: x.relay, prove: stubProve, relayers: [RELAYER], layout: 'bls',
    rpc: async (m, p) => { if (m === 'eth_call' && p[0].to === GATE) throw new Error('fetch failed'); return rpc(m, p); } });
  await rejects(y.crossOut({ gate: GATE, units: UNITS, destKey, destProof }), /fetch failed/);
  nothingSent(x, UNITS + 1000n); assert.equal(x.relay.quotes.length, 0, 'no quote was asked for either');
});

// ── TaxisV2Adapter.redeemToBitcoin: the redeem key ──
// A kind 2 gate (generation one, TaxisWeGate.redeemCommit, taxis/sol/src/TaxisWeGate.sol:849-861) records any non-zero 32 bytes as the lock's
// key, once, and burns the NFT: "a key that is not the hash of any secret the owner holds leaves the lock unopenable, and it cannot be undone.
// A wallet derives the key from its own secret, shows it before it sends" (TaxisWeGate.sol:846-848; TaxisV2Adapter.sol:81-83 says the same).
// What opens the lock afterwards (taxis/gate/core/src/lib.rs check 3): the recorded key is sha256("tacit-taxis/redeem/v2" ‖ S ‖ r) for the
// redeemer's private r, S being the gate's values for the lock.
const opens = (S, r, recorded) => hex(sha256(concatBytes(enc('tacit-taxis/redeem/v2'), S, r))) === hex(recorded);
const TXGATE = '0x' + '6a'.repeat(20), LOCKNFT = '0x' + '10'.repeat(20), VAULT = '0x' + 'a7'.repeat(20), NFT = 7n, SATS = 100_000n, SEED = key('lock seed');
const addrWord = (a) => a.slice(2).padStart(64, '0'), bytesWord = (b) => w32(32) + w32(b.length) + hex(b).padEnd(Math.ceil(b.length / 32) * 64, '0');
const statementOf = (o = {}) => taxisStatementV2({ chainId: CHAIN, gate: TXGATE, seed: SEED, lockVersion: 2, horizon: 1_893_456_000, ...o });
/** The adapter, its lock NFT, vault and gate, as their public reads answer (TaxisV2Adapter; TaxisLock.Record; TaxisVault.escrowed;
 * TaxisWeGate.gateValues and redeemKeyOf). */
function taxis(chain, { commits = 1n, gate = TXGATE, statement = statementOf(), sats = SATS, seed = SEED, asset = ASSET.TXBTC, classId = 99n, escrowed = 1n, redeemed = 0n } = {}) {
  const v = chain.views;
  v.set(`${ADAPTER}:${VIEW.gate}`, addrWord(gate)); v.set(`${ADAPTER}:${VIEW.lockNft}`, addrWord(LOCKNFT));
  v.set(`${ADAPTER}:${VIEW.commits}`, w32(commits));
  v.set(`${LOCKNFT}:${VIEW.record}${w32(NFT)}`, [hex(key('txid')), w32(1), w32(sats), w32(1_700_000_000), hex(seed), hex(key('output key')), hex(key('ciphertext')), w32(99)].join(''));
  v.set(`${TXGATE}:${VIEW.gateValues}${hex(seed)}`, bytesWord(statement));
  v.set(`${ADAPTER}:${VIEW.asset}`, w32(asset)); v.set(`${ADAPTER}:${VIEW.classId}`, w32(classId)); v.set(`${ADAPTER}:${VIEW.vault}`, addrWord(VAULT));
  v.set(`${VAULT}:${VIEW.escrowed}${w32(NFT)}`, w32(escrowed)); v.set(`${TXGATE}:${VIEW.redeemKeyOf}${hex(seed)}`, w32(redeemed));
}
const EXPIRY = BigInt(Math.floor(Date.now() / 1000) + 3600);

await t('txBTC exit: the statement and the redeem key are the gate program\'s, against its own fixture', async () => {
  // taxis/gate/core/tests/fixtures/make2.sh makes the key in Python from the layout of taxis/STATEMENT-v2.md, and burn_v2.rs checks the Rust
  // against it with a real storage proof: the same inputs give the same key here
  const fx = JSON.parse(readFileSync(new URL('../../taxis/gate/core/tests/fixtures/burn2.json', import.meta.url), 'utf8'));
  const want = /FIXTURE_KEY: &str = "0x([0-9a-f]{64})"/.exec(readFileSync(new URL('../../taxis/gate/core/tests/burn_v2.rs', import.meta.url), 'utf8'))[1];
  const S = taxisStatementV2({ chainId: fx.chainId, gate: fx.pool, seed: fx.seed, lockVersion: fx.lockVersion, horizon: fx.horizon });
  assert.equal(S.length, 102);
  assert.equal(hex(taxisRedeemKey(S, sha256(enc('tacit-taxis gate test redeemer v2 secret')))), want);
  assert.deepEqual(readTaxisStatementV2(S), { chainId: BigInt(fx.chainId), gate: fx.pool.toLowerCase(), seed: fx.seed, lockVersion: fx.lockVersion, horizon: BigInt(fx.horizon) });
  // any other bytes are no kind 2 statement: a kind 1 one (60 bytes of parameters), a longer one, another tag
  const kind1 = concatBytes(enc('tacit-taxis-statement-v2'), Uint8Array.of(1, 0, 0, 0, 60, 0, 0, 0), new Uint8Array(60));
  for (const bad of [kind1, concatBytes(S, Uint8Array.of(0)), S.subarray(0, 101), concatBytes(enc('tacit-taxis-statement-v1'), S.subarray(24))]) {
    assert.equal(readTaxisStatementV2(bad), null);
    assert.throws(() => taxisRedeemKey(bad, new Uint8Array(32)), /not a kind 2/);
  }
  assert.throws(() => taxisRedeemKey(S, new Uint8Array(31)), /32 bytes/);
});

await t('txBTC exit: the key the gate records is made from the lock\'s statement and the wallet\'s own secret, and a wallet rebuilt from its key opens the lock', async () => {
  const x = await walletWith(SATS + 500n, ASSET.TXBTC, 500n);
  taxis(x.chain);
  const sent = await x.w.redeemToBitcoin({ adapter: ADAPTER, gate: TXGATE, nftId: NFT, expiry: EXPIRY, maxFee: 1000n });
  assert.equal(sent.state, 'queued');
  const { fn, tx } = decodeTxCall(x.relay.sent[0].data);
  assert.equal(fn, 'redeemToBitcoin'); assert.equal(tx.exit, SATS, 'the exit is the lock\'s sats'); assert.equal(tx.recipient, ADAPTER); assert.equal(tx.caller, ADAPTER);
  const word = (i) => tx.exitData.subarray(32 * i, 32 * i + 32);
  assert.equal(tx.exitData.length, 160); assert.equal(BigInt('0x' + hex(word(0))), NFT); assert.equal(BigInt('0x' + hex(word(2))), EXPIRY);
  assert.ok(word(3).every((b) => !b) && word(4).every((b) => !b), 'a gate that opens by the secret takes no key to pay and no fee');
  const recorded = word(1), S = statementOf();
  assert.equal(hex(recorded), hex(sent.redeemKey)); assert.equal(hex(sent.statement), hex(S));
  // the secret is the wallet's own: from its root and the statement the chain gives, and nothing else
  const again = poolKeys(x.root, { chainId: CHAIN, pool: POOL }).redeemSecret(S);
  assert.ok(opens(S, again, recorded), 'a wallet rebuilt from its key has the secret that opens the lock');
  assert.ok(opens(S, poolKeys(x.root).redeemSecret(S), recorded), 'whichever pool it is opened for');
  // one secret a lock, and none of it is another wallet's, the root, or a Bitcoin key
  assert.notEqual(hex(again), hex(x.keys.redeemSecret(statementOf({ seed: key('another lock') }))));
  assert.notEqual(hex(again), hex(poolKeys(new Uint8Array(32).fill(6)).redeemSecret(S)));
  for (const r of [btcPriv, x.root, destKey]) assert.ok(!opens(S, r, recorded));
  // the person was shown the lock and the key
  assert.equal(x.shown[0].lock, NFT); assert.equal(x.shown[0].redeemKey, hex(recorded)); assert.equal(x.shown[0].recipient, ADAPTER);
  assert.equal(x.w.balance(ASSET.TXBTC), 0n);
});

await t('txBTC exit: a key given by hand is not taken (a Bitcoin key as K, the audit\'s loss), nor any other exit data', async () => {
  const x = await walletWith(SATS + 500n, ASSET.TXBTC, 500n);
  taxis(x.chain);
  for (const K of [destKey, key('some hash'), taxisRedeemKey(statementOf(), x.keys.redeemSecret(statementOf()))]) {
    await rejects(x.w.exitTo({ router: ADAPTER, fn: 'redeemToBitcoin', asset: ASSET.TXBTC, units: SATS, maxFee: 1000n,
      exitData: exitData.taxisRedeem({ nftId: NFT, K: '0x' + hex(K), expiry: EXPIRY, rx: 0n, s: 0n }) }), /goes through redeemToBitcoin\(\)/);
  }
  nothingSent(x, SATS + 500n, ASSET.TXBTC); assert.equal(x.relay.quotes.length, 0);
  // the builder takes no key either: it makes it
  assert.throws(() => taxisRedeemExit({ statement: key('not a statement'), secret: new Uint8Array(32), nftId: NFT, expiry: EXPIRY, nowSecs: 1 }), /not a kind 2/);
  const made = taxisRedeemExit({ statement: statementOf(), secret: key('r'), K: destKey, rx: 1n, s: 2n, payTo: destKey, exitFee: 300n, nftId: NFT, expiry: 2_000_000_000, nowSecs: 1_900_000_000 });
  assert.ok(opens(statementOf(), key('r'), made.K), 'a K handed to the builder is not read');
  assert.ok(made.exitData.subarray(96).every((b) => b === 0), 'nor a key to pay or a fee: rx and s are zero');
  assert.throws(() => taxisRedeemExit({ statement: statementOf(), secret: key('r'), nftId: NFT, expiry: 1_800_000_000, nowSecs: 1_900_000_000 }), /expiry/);
});

await t('txBTC exit: a statement for another chain, gate or lock, another gate than the adapter\'s, and a gate that takes a signed key, send nothing', async () => {
  const x = await walletWith(SATS + 500n, ASSET.TXBTC, 500n);
  const go = () => x.w.redeemToBitcoin({ adapter: ADAPTER, gate: TXGATE, nftId: NFT, expiry: EXPIRY, maxFee: 1000n });
  // a key made for any of these statements is no key for the lock: sha256(tag ‖ S ‖ r) with the wrong S opens nothing
  for (const o of [{ chainId: 1n }, { gate: '0x' + '6b'.repeat(20) }, { seed: key('another lock') }]) {
    taxis(x.chain, { statement: statementOf(o) });
    await rejects(go(), /not one for this chain, gate and lock/);
  }
  for (const statement of [new Uint8Array(0), statementOf().subarray(0, 60), concatBytes(enc('tacit-taxis-statement-v2'), Uint8Array.of(1, 0, 0, 0, 60, 0, 0, 0), new Uint8Array(60))]) {
    taxis(x.chain, { statement });
    await rejects(go(), /not one for this chain, gate and lock/);
  }
  taxis(x.chain, { gate: '0x' + '6b'.repeat(20) });
  await rejects(go(), /another gate than the one named/);
  // kind 1 takes a BIP-340 key and its signature, which the gate checks; a hash key there would revert, and this wallet builds no other
  taxis(x.chain, { commits: 0n });
  await rejects(go(), /does not build/);
  taxis(x.chain, { sats: 0n });
  await rejects(go(), /no such lock/);
  // an adapter that has none of these reads (generation zero's), and a gate that takes no key to pay being given one
  x.chain.views.clear();
  await rejects(go(), /did not answer as it should/);
  taxis(x.chain);
  await rejects(x.w.redeemToBitcoin({ adapter: ADAPTER, gate: TXGATE, nftId: NFT, expiry: EXPIRY, maxFee: 1000n, payTo: destKey, exitFee: 300n }), /takes no key to pay/);
  await rejects(x.w.redeemToBitcoin({ adapter: ADAPTER, gate: TXGATE, nftId: NFT, expiry: 1n, maxFee: 1000n }), /expiry/);
  nothingSent(x, SATS + 500n, ASSET.TXBTC); assert.equal(x.relay.quotes.length, 0);
});

await t('txBTC exit: it names no Bitcoin key and no fee, asks the adapter for no read it does not have, and refuses a caller that gives either', async () => {
  const x = await walletWith(SATS + 500n, ASSET.TXBTC, 500n);
  taxis(x.chain); // the adapter of the txBTC line has `gate`, `lock` and `commits` and no `signedOut`: the mock answers no other read of it
  const go = (o) => x.w.redeemToBitcoin({ adapter: ADAPTER, gate: TXGATE, nftId: NFT, expiry: EXPIRY, maxFee: 1000n, ...o });
  // a key to pay or a fee would be shown to nobody and bound by nothing: the gate records K alone (TaxisWeGate.redeemCommit)
  for (const o of [{ payTo: destKey, exitFee: 300n }, { payTo: destKey }, { exitFee: 300n }, { payTo: offCurve, exitFee: 0n }]) await rejects(go(o), /takes no key to pay and no fee/);
  nothingSent(x, SATS + 500n, ASSET.TXBTC); assert.equal(x.relay.quotes.length, 0); assert.deepEqual(x.chain.viewed, []);
  await go();
  // every read of the exit, in order: none asks whether the locks are signed out
  assert.deepEqual(x.chain.viewed, [`${ADAPTER}:${VIEW.gate}`, `${ADAPTER}:${VIEW.commits}`, `${ADAPTER}:${VIEW.asset}`, `${ADAPTER}:${VIEW.lockNft}`, `${LOCKNFT}:${VIEW.record}${w32(NFT)}`,
    `${ADAPTER}:${VIEW.classId}`, `${ADAPTER}:${VIEW.vault}`, `${VAULT}:${VIEW.escrowed}${w32(NFT)}`, `${TXGATE}:${VIEW.redeemKeyOf}${hex(SEED)}`, `${TXGATE}:${VIEW.gateValues}${hex(SEED)}`]);
  assert.equal(VIEW.signedOut, undefined);
  // abi.encode(nftId, K, expiry, rx, s) with rx and s zero, K the wallet's own hash (TaxisV2Adapter.redeemToBitcoin decodes five words)
  const { fn, tx } = decodeTxCall(x.relay.sent[0].data), word = (i) => tx.exitData.subarray(32 * i, 32 * i + 32);
  assert.equal(fn, 'redeemToBitcoin'); assert.equal(tx.exitData.length, 160); assert.equal(tx.exit, SATS);
  assert.equal(BigInt('0x' + hex(word(0))), NFT); assert.equal(BigInt('0x' + hex(word(2))), EXPIRY);
  assert.equal(BigInt('0x' + hex(word(3))), 0n); assert.equal(BigInt('0x' + hex(word(4))), 0n);
  assert.ok(opens(statementOf(), x.keys.redeemSecret(statementOf()), word(1)), 'the key recorded is the hash of the statement and the wallet\'s secret');
  assert.equal(x.shown[0].lock, NFT); assert.equal(x.shown[0].redeemKey, hex(word(1))); assert.equal(x.shown[0].bitcoinKey, undefined); assert.equal(x.shown[0].bitcoinFee, undefined);
});

await t('txBTC exit: what the adapter or the gate would refuse is refused before anything is proven', async () => {
  const x = await walletWith(SATS + 500n, ASSET.TXBTC, 500n);
  const go = (o) => x.w.redeemToBitcoin({ adapter: ADAPTER, gate: TXGATE, nftId: NFT, expiry: EXPIRY, maxFee: 1000n, ...o });
  for (const [state, why] of [[{ asset: 6n }, /another asset than this pool's txBTC/], [{ classId: 98n }, /another class/],
    [{ escrowed: 0n }, /not in the vault/], [{ redeemed: 1n }, /already redeemed/]]) {
    taxis(x.chain, state);
    await rejects(go(), why);
  }
  nothingSent(x, SATS + 500n, ASSET.TXBTC); assert.equal(x.relay.quotes.length, 0); assert.equal(x.shown.length, 0);
  // the id comes from the pool's settings: none, no exit; the adapter's has to be it
  const bare = await walletWith(SATS + 500n, ASSET.TXBTC, 500n, { txbtc: null });
  taxis(bare.chain);
  await rejects(bare.w.redeemToBitcoin({ adapter: ADAPTER, gate: TXGATE, nftId: NFT, expiry: EXPIRY, maxFee: 1000n }), /name no txBTC asset/);
  const six = await walletWith(SATS + 500n, 6n, 500n, { txbtc: { asset: 6n } });
  taxis(six.chain, { asset: 6n });
  await six.w.redeemToBitcoin({ adapter: ADAPTER, gate: TXGATE, nftId: NFT, expiry: EXPIRY, maxFee: 1000n });
  assert.equal(decodeTxCall(six.relay.sent[0].data).tx.asset, 6n);
});

await t('txBTC exit: one lock\'s worth cannot pay a relayer, and the wallet says so before the person is asked; their own account can', async () => {
  const x = await walletWith(SATS, ASSET.TXBTC, 500n);
  taxis(x.chain);
  const go = (o) => x.w.redeemToBitcoin({ adapter: ADAPTER, gate: TXGATE, nftId: NFT, expiry: EXPIRY, maxFee: 1000n, ...o });
  await rejects(go(), /send this exit from your own account/);
  assert.equal(x.shown.length, 0); nothingSent(x, SATS, ASSET.TXBTC);
  const own = await go({ self: { from: '0x' + '41'.repeat(20) } });
  assert.equal(own.tx.exit, SATS); assert.equal(own.fee, 0n);
});

await t('txBTC: past the settings\' stop time nothing is brought in or redeemed, and no exit is left open past it', async () => {
  const past = BigInt(Math.floor(Date.now() / 1000) - 60);
  const x = await walletWith(SATS + 500n, ASSET.TXBTC, 500n, { txbtc: { asset: ASSET.TXBTC, stopAt: Number(past) } });
  taxis(x.chain);
  const go = (w, o) => w.redeemToBitcoin({ adapter: ADAPTER, gate: TXGATE, nftId: NFT, expiry: EXPIRY, maxFee: 1000n, ...o });
  await rejects(go(x.w), /stopped on \d{4}-\d\d-\d\d.*Move what you hold/);
  assert.throws(() => x.w.shieldCall(ASSET.TXBTC, 1n, 1n), /stopped on/);
  await rejects(x.w.checkShield(ASSET.TXBTC, 1n), /stopped on/);
  assert.equal(x.w.shieldCall(ETH, 1n, 10n ** 10n).deposit, 1, 'ETH is not touched, and no number went to the refused deposit (0 is the note the scan found)');
  nothingSent(x, SATS + 500n, ASSET.TXBTC); assert.deepEqual(x.chain.viewed, []);
  // before it: an exit whose expiry passes it is refused (a proven exit can be sent until its expiry), one that ends first goes
  const soon = Number(EXPIRY) + 100;
  const y = await walletWith(SATS + 500n, ASSET.TXBTC, 500n, { txbtc: { asset: ASSET.TXBTC, stopAt: soon } });
  taxis(y.chain);
  await rejects(go(y.w, { expiry: BigInt(soon + 1) }), /give an expiry before then/);
  await go(y.w, { expiry: BigInt(soon) });
  assert.equal(y.relay.sent.length, 1);
});

await t('the two commitments are written once each in the wallet\'s code', async () => {
  const dir = new URL('../../dapp/pool-v2/', import.meta.url);
  const count = (tag) => readdirSync(dir).filter((f) => f.endsWith('.js')).reduce((n, f) => n + readFileSync(new URL(f, dir), 'utf8').split(`'${tag}`).length - 1, 0);
  for (const tag of ['tacit-taxis/redeem/v2', 'tacit-gate-dest-v3', 'tacit-evm-token-v2', 'tacit-taxis-statement-v2']) assert.equal(count(tag), 1, tag);
});

// ── SwapEscrow.lock: the note it refunds to ──
const NO_MEMO = '0x' + hex(keccak_256(new Uint8Array()));
const lockTerms = (refundInner, now = Math.floor(Date.now() / 1000), more = {}) => ethFirstLockExit({ nowSecs: now, asset: ETH, units: UNITS, T: '02' + hex(E.xonlyOf(key('adaptor'))), deadline: now + ETH_FIRST_MIN_SECS + 60,
  claimInner: 777n, claimMemoHash: NO_MEMO, claimFallback: '0x' + '11'.repeat(20), refundInner, refundMemoHash: NO_MEMO, refundFallback: '0x' + '22'.repeat(20), ...more });

await t('escrow: a lock that would refund to a note that is not the wallet\'s is not sent; one that refunds to its own deposit is, and the refund is found', async () => {
  const x = await walletWith(UNITS + 1000n);
  // SwapEscrow.lock checks the two inners are below R and the fallbacks are set (contracts/poolv2/src/SwapEscrow.sol:171-172); it cannot know whose they are
  const stray = 12345n;
  assert.ok(stray < R);
  await rejects(x.w.exitTo({ router: ESCROW, fn: 'lock', asset: ETH, units: UNITS, exitData: lockTerms(stray).exitData }), /refund to a note that is not this wallet's/);
  // another wallet's deposit, and the claim side's inner in the refund's place
  const other = poolKeys(new Uint8Array(32).fill(6), { chainId: CHAIN, pool: POOL }).depositInner(0);
  await rejects(x.w.exitTo({ router: ESCROW, fn: 'lock', asset: ETH, units: UNITS, exitData: lockTerms(other).exitData }), /not this wallet's/);
  await rejects(x.w.exitTo({ router: ESCROW, fn: 'lock', asset: ETH, units: UNITS, exitData: lockTerms(777n).exitData }), /not this wallet's/);
  // exit data that is not a lock's terms
  await rejects(x.w.exitTo({ router: ESCROW, fn: 'lock', asset: ETH, units: UNITS, exitData: exitData.crossOut(5n) }), /Not an escrow lock/);
  await rejects(x.w.exitTo({ router: ESCROW, fn: 'lock', asset: ETH, units: UNITS }), /Not an escrow lock/);
  nothingSent(x, UNITS + 1000n);
  // its own: the number it reserved for this lock
  const mine = x.w.reserveInner();
  await x.w.exitTo({ router: ESCROW, fn: 'lock', asset: ETH, units: UNITS, exitData: lockTerms(mine.inner).exitData });
  const { fn, tx } = decodeTxCall(x.relay.sent[0].data);
  assert.equal(fn, 'lock');
  // the provider never answers: after the deadline the escrow shields the funds to refundInner (SwapEscrow.sol:244, 298)
  x.chain.transact(11n, { nf: [tx.nf[0], 0n] });
  x.chain.shield(12n, UNITS, mine.inner); x.chain.head = 13n;
  await x.w.sync();
  assert.equal(x.w.balance(ETH), UNITS, 'the refund is a note of this wallet');
  // and a wallet rebuilt from the root alone finds it too
  const fresh = createPoolV2Wallet({ root: x.root, chainId: CHAIN, pool: POOL, deployBlock: 3n, rpc: x.chain.rpc, relay: x.relay, prove: stubProve, relayers: [RELAYER], layout: 'bls' });
  await fresh.sync();
  assert.equal(fresh.balance(ETH), UNITS);
});

await t('escrow: a number this browser handed out past the scan\'s reach still counts as the wallet\'s', async () => {
  const store = new Map(), chain = fakeChain(), relay = stubRelay(), root = new Uint8Array(32).fill(5);
  const keys = poolKeys(root, { chainId: CHAIN, pool: POOL });
  chain.shield(5n, UNITS + 1000n, keys.depositInner(0));
  const w = createPoolV2Wallet({ root, chainId: CHAIN, pool: POOL, deployBlock: 3n, rpc: chain.rpc, relay, prove: stubProve, relayers: [RELAYER], layout: 'bls',
    store: { get: (k) => store.get(k) ?? null, set: (k, v) => store.set(k, v), remove: (k) => store.delete(k) } });
  await w.sync();
  let last;
  for (let i = 0; i < 30; i++) last = w.reserveInner(); // prompts that were refused, say: numbers 1 .. 30, the scan tries 0 .. 20
  assert.equal(last.deposit, 30);
  await w.exitTo({ router: ESCROW, fn: 'lock', asset: ETH, units: UNITS, exitData: lockTerms(last.inner).exitData });
  assert.equal(relay.sent.length, 1);
  await rejects(w.exitTo({ router: ESCROW, fn: 'lock', asset: ETH, units: 1n, exitData: lockTerms(keys.depositInner(31)).exitData }), /not this wallet's/);
});

await t('escrow: a lock whose note or fallback could not be paid, or whose terms disagree with the exit, is not sent; the refund fallback is shown', async () => {
  const x = await walletWith(UNITS + 1000n);
  const mine = x.w.reserveInner();
  const terms = (more) => lockTerms(mine.inner, undefined, more).exitData;
  const go = (data, o = {}) => x.w.exitTo({ router: ESCROW, fn: 'lock', asset: ETH, units: UNITS, exitData: data, ...o });
  // the refund would be bound to a memo this wallet does not have: the escrow could only pay the fallback
  await rejects(go(terms({ refundMemoHash: '0x' + '01'.repeat(32) })), /refund note could never be made/);
  // terms of another asset or amount than the exit, a fallback the escrow or the pool cannot take back out (the escrow reverts all three)
  for (const more of [{ asset: 5n }, { units: UNITS - 1n }, { claimFallback: POOL }, { refundFallback: ESCROW }]) await rejects(go(terms(more)), /escrow would refuse these terms/);
  // a zero claim memo hash, which the builder refuses too: written into the terms by hand, at its word
  const raw = toBytes(terms({}));
  raw.fill(0, 8 * 32, 9 * 32);
  await rejects(go(raw), /escrow would refuse these terms/);
  // a deadline that is past by the time of the call
  await rejects(go(terms({}), { now: Date.now() + 1000 * (ETH_FIRST_MIN_SECS + 120) }), /escrow would refuse these terms/);
  nothingSent(x, UNITS + 1000n);
  assert.equal(x.shown.length, 0, 'nobody was asked to agree to a lock that is refused');
  await go(terms({}));
  assert.equal(x.shown.at(-1).refundFallback, '0x' + '22'.repeat(20));
  assert.equal(x.relay.sent.length, 1);
});

// ── a router run: where a swap's output goes, and a deposit into V2 ──
const ROUTER = '0x' + '52'.repeat(20), VENUE = '0x' + '11'.repeat(20);
/** The pool's unit of a swap's output (1 wei... a sat for txBTC), which the wallet reads before it sends a swap. */
const unitOf = (chain, asset, unit) => chain.views.set(`${POOL}:${SEL.unitOf}${w32(asset)}`, w32(unit));
// abi.encode(uint8(1), Swap(venue, venueCall, assetOut, minOut, deadline, innerOut, memoOut)) with an empty venueCall
const swapData = ({ assetOut = ASSET.TXBTC, minOut = 600n, deadline = BigInt(Math.floor(Date.now() / 1000) + 600), innerOut, memoOut = new Uint8Array() }) => concatBytes(
  hexToBytes(w32(1) + w32(0x40) + w32(BigInt(VENUE)) + w32(0xe0) + w32(assetOut) + w32(minOut) + w32(deadline) + w32(innerOut) + w32(0x100) + w32(0) + w32(memoOut.length)),
  memoOut, new Uint8Array((32 - (memoOut.length % 32)) % 32));

await t("router: a swap's exit data is read where the router's abi.decode reads it (encodings made by `cast abi-encode`)", () => {
  // cast abi-encode "f(uint8,(address,bytes,uint256,uint256,uint256,uint256,bytes))" 1 "(0x11..11,0xdeadbeefcafe,5,600,1900000000,7,0x0102030405)"
  const withCall = hexToBytes('0000000000000000000000000000000000000000000000000000000000000001' + '0000000000000000000000000000000000000000000000000000000000000040'
    + '0000000000000000000000001111111111111111111111111111111111111111' + '00000000000000000000000000000000000000000000000000000000000000e0'
    + '0000000000000000000000000000000000000000000000000000000000000005' + '0000000000000000000000000000000000000000000000000000000000000258'
    + '00000000000000000000000000000000000000000000000000000000713fb300' + '0000000000000000000000000000000000000000000000000000000000000007'
    + '0000000000000000000000000000000000000000000000000000000000000120' + '0000000000000000000000000000000000000000000000000000000000000006'
    + 'deadbeefcafe0000000000000000000000000000000000000000000000000000' + '0000000000000000000000000000000000000000000000000000000000000005'
    + '0102030405000000000000000000000000000000000000000000000000000000');
  const x = decodeSwapShield(withCall);
  assert.deepEqual([x.assetOut, x.minOut, x.deadline, x.innerOut, hex(x.memoOut)], [5n, 600n, 1900000000n, 7n, '0102030405']);
  // the same with an empty venueCall and memo, which is what `swapData` here makes
  assert.equal(hex(swapData({ assetOut: 5n, deadline: 1900000000n, innerOut: 7n })), '0000000000000000000000000000000000000000000000000000000000000001'
    + '0000000000000000000000000000000000000000000000000000000000000040' + '0000000000000000000000001111111111111111111111111111111111111111'
    + '00000000000000000000000000000000000000000000000000000000000000e0' + '0000000000000000000000000000000000000000000000000000000000000005'
    + '0000000000000000000000000000000000000000000000000000000000000258' + '00000000000000000000000000000000000000000000000000000000713fb300'
    + '0000000000000000000000000000000000000000000000000000000000000007' + '0000000000000000000000000000000000000000000000000000000000000100'
    + '0000000000000000000000000000000000000000000000000000000000000000' + '0000000000000000000000000000000000000000000000000000000000000000');
  for (const bad of [new Uint8Array(), withCall.slice(0, 200), exitData.v2Deposit({ v2Asset: 1, shareCount: 1, amount: 1, body: 1, refund: VENUE })]) assert.equal(decodeSwapShield(bad), null);
});

await t("router: a swap that would shield its output to a note that is not the wallet's is not sent; one to its own is, and the output is found", async () => {
  const x = await walletWith(UNITS + 1000n);
  unitOf(x.chain, ASSET.TXBTC, 1n);
  const go = (data, o = {}) => x.w.exitTo({ router: ROUTER, fn: 'run', asset: ETH, units: UNITS, exitData: data, ...o });
  const stranger = poolKeys(new Uint8Array(32).fill(6), { chainId: CHAIN, pool: POOL });
  // a numbered deposit of nobody's (a number of this wallet's past what it has handed out or scans is still nobody's here), another wallet's
  for (const innerOut of [12345n, stranger.depositInner(0), x.keys.depositInner(5000)]) await rejects(go(swapData({ innerOut })), /not this wallet's/);
  // a memo to someone else, with the inner it makes for them; and a memo to us that does not open to the inner named
  const mineMemo = seal(x.keys, 0n, new Uint8Array(32).fill(9)).memo, theirs = seal(stranger, 0n, new Uint8Array(32).fill(8)).memo;
  const innerFor = (k, memo) => innerOf(k.npk, k.memoRho(open(k, memo).s));
  await rejects(go(swapData({ innerOut: innerFor(stranger, theirs), memoOut: theirs })), /not this wallet's/);
  await rejects(go(swapData({ innerOut: innerFor(x.keys, mineMemo) + 1n, memoOut: mineMemo })), /not this wallet's/);
  await rejects(go(swapData({ innerOut: innerFor(x.keys, mineMemo), memoOut: theirs })), /not this wallet's/);
  // the router's own reverts: the output is the input's asset, or the deadline is past
  const inner = x.w.reserveInner().inner;
  await rejects(go(swapData({ innerOut: inner, assetOut: ETH })), /router would refuse this swap/);
  await rejects(go(swapData({ innerOut: inner, deadline: 1n })), /router would refuse this swap/);
  // more units than one note holds, which the router refuses as BelowMinOut
  await rejects(go(swapData({ innerOut: inner, minOut: 2n ** 64n })), /more than one note holds/);
  // what cannot be read cannot be shown, and is not sent
  for (const data of [new Uint8Array(), exitData.crossOut(5n), swapData({ innerOut: inner }).slice(0, 200)]) await rejects(go(data), /neither a swap nor a V2 deposit/);
  nothingSent(x, UNITS + 1000n);
  assert.equal(x.shown.length, 0);
  // to a numbered deposit of its own, no memo: sent, and the person is shown what comes back
  await go(swapData({ innerOut: inner, minOut: 600n }));
  assert.equal(x.shown.at(-1).assetOut, ASSET.TXBTC);
  assert.equal(x.shown.at(-1).minOut, 600n);
  const sent = decodeTxCall(x.relay.sent[0].data);
  assert.equal(sent.fn, 'run');
  x.chain.transact(11n, { nf: [sent.tx.nf[0], 0n] });
  x.chain.shield(12n, 700n, inner, ASSET.TXBTC); x.chain.head = 13n;
  await x.w.sync();
  assert.equal(x.w.balance(ASSET.TXBTC), 700n, "the swap's output is a note of this wallet");
  // with a memo to itself: sent too, and found from the memo, its amount the one the router shielded
  const y = await walletWith(UNITS + 1000n);
  unitOf(y.chain, ASSET.TXBTC, 1n);
  const memo = seal(y.keys, 0n, new Uint8Array(32).fill(7)).memo, to = innerFor(y.keys, memo);
  await y.w.exitTo({ router: ROUTER, fn: 'run', asset: ETH, units: UNITS, exitData: swapData({ innerOut: to, memoOut: memo }) });
  y.chain.transact(11n, { nf: [decodeTxCall(y.relay.sent[0].data).tx.nf[0], 0n] });
  y.chain.shield(12n, 800n, to, ASSET.TXBTC, memo); y.chain.head = 13n;
  await y.w.sync();
  assert.equal(y.w.balance(ASSET.TXBTC), 800n);
});

await t('router: a V2 deposit whose amount is not the exit, or whose refund could not be paid, is not sent; one V2 already holds is not sent, and one that reverts for that is funded', async () => {
  const x = await walletWith(UNITS + 1000n);
  const V2 = '0x' + '2a'.repeat(20);
  // the deposit's key, `cast keccak` of abi.encode(bytes32(1), uint256(1), bytes32(7), uint256(5000000), address(0x11..11)) (depositKey)
  const KEY = '20b43acb62ff96502c22391d22be1e5a958977dff95e4f423f41dc216887933b';
  const holds = (refund) => x.chain.views.set(`${V2}:${VIEW.pending}${KEY}`, w32(BigInt(refund)) + w32(0n) + w32(0n));
  x.chain.views.set(`${ROUTER}:${VIEW.v2}`, w32(BigInt(V2)));
  holds(0);
  const dep = (o) => exitData.v2Deposit({ v2Asset: 1n, shareCount: 1n, amount: UNITS, body: 7n, refund: VENUE, ...o });
  const go = (data) => x.w.exitTo({ router: ROUTER, fn: 'run', asset: ETH, units: UNITS, exitData: data });
  for (const o of [{ amount: UNITS - 1n }, { refund: ROUTER }, { refund: POOL }, { refund: '0x' + '00'.repeat(20) }]) await rejects(go(dep(o)), /router would refuse this deposit/);
  holds(VENUE);
  await rejects(go(dep({})), /V2 already holds this deposit/);
  nothingSent(x, UNITS + 1000n);
  assert.equal(x.shown.length, 0);
  holds(0);
  const first = await go(dep({}));
  assert.equal(x.shown.at(-1).refund, VENUE);
  assert.equal(x.relay.sent.length, 1);
  assert.ok(x.chain.viewed.includes(`${V2}:${VIEW.pending}${KEY}`), 'the key V2 keeps the deposit by');
  // it reverted: someone else made the same deposit first (at their cost), so it is funded; without that it is a failure
  x.relay.wait = async () => ({ state: 'failed', error: 'reverted on chain' });
  assert.equal((await first.settled()).state, 'failed');
  holds(VENUE);
  assert.equal((await first.settled()).state, 'funded');
});

// The guest's cut-off (contracts/sp1/pool-s/cxfer-core/src/gate_scan.rs, `the_cutoff_is_the_running_maximum_of_the_median_of_the_last_eleven_header_times`):
// fewer than six blocks after genesis leave the median zero; six at m+1001..m+1006 (m = the two-hour margin) give a cut-off of 1001.
await t('cross-out mint: it waits until the guest would count it, by the guest\'s own vectors', async () => {
  const G = 900_000, m = 7200, ask = (times, entryTime, tipHeight = G + times.length) => crossoutMintReasons({ genesisHeight: G, tipHeight, times, entryTime });
  const at = (from, n) => Array.from({ length: n }, (_, i) => from + i);
  assert.match(ask(at(m + 1001, 5), 1)[0], /would not be counted/);
  assert.deepEqual(ask(at(m + 1001, 6), 1001), []);
  assert.equal(ask(at(m + 1001, 6), 1002).length, 1);
  assert.equal(ask(at(1001, 6), 1).length, 1, 'a median inside the margin of zero');
  // later: the median of the last eleven, older headers ignored
  const times = Array.from({ length: 20 }, (_, i) => 1_800_000_000 + 600 * (i + 1)), cutoff = 1_800_000_000 + 600 * 15 - m;
  assert.deepEqual(ask(times, cutoff), []);
  assert.equal(ask(times, cutoff + 1).length, 1);
  assert.deepEqual(ask(times.slice(-11), cutoff, G + 20), [], 'the last eleven are enough');
  assert.match(ask(times.slice(-10), cutoff, G + 20)[0], /last 11 Bitcoin blocks/);
  assert.equal(ask(times, 1, G).length, 1, 'nothing reflected yet');
  assert.match(crossoutMintReasons({ genesisHeight: G, tipHeight: G + 1, times: [undefined], entryTime: 1 })[0], /header times/);
  assert.match(crossoutMintReasons({ genesisHeight: G, times: [], entryTime: 1 })[0], /not a number/);
});

await t('an asset\'s unit is read with its token\'s decimals, and refused when they changed since the pool listed it', async () => {
  const x = await walletWith(UNITS);
  const TOKEN = '0x' + '7e'.repeat(20), A = 12345n;
  const list = (unit, decimals) => {
    x.chain.views.set(`${POOL}:${SEL.tokenOf}${w32(A)}`, w32(BigInt(TOKEN)));
    x.chain.views.set(`${POOL}:${SEL.unitOf}${w32(A)}`, w32(unit));
    x.chain.views.set(`${TOKEN}:${VIEW.decimals}`, w32(decimals));
  };
  list(10n ** 10n, 18n);
  assert.deepEqual(await x.w.assetUnit(A), { token: TOKEN, decimals: 18, unit: 10n ** 10n });
  assert.equal(await x.w.checkShield(A, 10n ** 10n), true);
  for (const [unit, decimals] of [[10n ** 10n, 19n], [10n ** 10n, 6n], [1n, 18n], [1n, 9n], [10n ** 19n, 26n], [1n, 28n], [1n, 2n ** 200n]]) {
    list(unit, decimals);
    await rejects(x.w.assetUnit(A), /decimals changed/);
    await rejects(x.w.checkShield(A, unit), /decimals changed/);
  }
  for (const decimals of [0n, 6n, 8n]) { list(1n, decimals); assert.equal((await x.w.assetUnit(A)).unit, 1n); }
  list(10n ** 19n, 27n);
  assert.equal((await x.w.assetUnit(A)).decimals, 27, 'the largest the pool lists');
});

// ── Bitcoin -> pool: the 0x2B burn's destination, and what kind of note is burned ──
// The mint guest's rule (contracts/sp1/pool-s/cxfer-core/src/gate_mint.rs:49-51, 114, 130): a burn mints only when its destination is
// keccak("tacit-gate-dest-v3" ‖ inner ‖ units out (8 bytes, big-endian) ‖ memo hash ‖ fee recipient (20 bytes)), inner is below R, the units
// out are no more than the note's, and the minter opens the note's commitment.
const gateDest = (inner, unitsOut, memoHash, feeTo) => keccak_256(concatBytes(enc('tacit-gate-dest-v3'), hexToBytes(w32(inner)), u64be(unitsOut), memoHash, feeTo));
const mintsFrom = (dest, { inner, unitsOut, memoHash, feeTo }, total) => inner < R && unitsOut <= total && hex(gateDest(inner, unitsOut, memoHash, feeTo)) === hex(dest);
const AUX = new Uint8Array(32), CB = E.gateChainBinding(1n, '75'.repeat(20)), BASSET = keccak_256(enc('wallet-audit/asset'));
const txidOf = (label) => hex(sha256(enc(`wallet-audit/txid/${label}`)));
const TOTAL = 1000n, BLIND = 7n;
// a note comes with the leaf it was found under (the builders require it); `leafBound` is the bound that leaf is of
const note = (label, bound, leafBound = bound) => {
  const n = { txid: txidOf(label), vout: 1, value: 546, priv: key(label), asset: BASSET, commitment: pedersenCommit(TOTAL, BLIND).toRawBytes(true), bound, units: TOTAL, blinding: BLIND };
  if (leafBound == null) return n;
  const { cx, cy } = E.commitmentXY(n.commitment), k = E.xonlyOf(n.priv);
  return { ...n, leaf: leafBound === 1 ? E.btcNoteLeafBound(BASSET, cx, cy, k, CB) : E.btcNoteLeaf(BASSET, cx, cy, k) };
};
const CARRIER = key('carrier'), CHANGE = E.p2trScript(E.xonlyOf(key('change')));
const commitTx = (commits, label) => {
  const f = { txid: txidOf(label), vout: 0, value: 200_000, priv: key(label), type: 'p2tr', clean: true };
  return E.buildCommitTx({ commits, funding: [f], change: { value: f.value - commits.reduce((s, c) => s + c.value, 0) - 2_000, script: CHANGE }, aux: AUX });
};
const burn = (nt, how, label) => {
  const plan = E.prepareBurn({ chainBinding: CB, burns: [{ note: nt, ...how }], carrierPriv: CARRIER, aux: AUX });
  const c = commitTx(plan.items.map((i) => i.commit), label);
  return E.buildBurnReveal(plan, { commitOutpoints: [{ txid: c.txid, vout: 0 }], outputs: [{ value: 546, script: CHANGE }], aux: AUX });
};
const asRelaySees = (nt, bound) => {
  const authKey = E.xonlyOf(nt.priv);
  return { vin: 1, txidRaw: E.rawTxid(nt.txid), vout: nt.vout, asset: nt.asset, authKey, nullifier: E.noteNullifier({ asset: nt.asset, ...E.commitmentXY(nt.commitment), authKey, bound }, CB) };
};
const leafOfNote = (nt, bound) => {
  const { cx, cy } = E.commitmentXY(nt.commitment), k = E.xonlyOf(nt.priv);
  return bound ? E.btcNoteLeafBound(nt.asset, cx, cy, k, CB) : E.btcNoteLeaf(nt.asset, cx, cy, k);
};

await t('deposits: a host with no store, or one whose store fails, still hands each number out once', async () => {
  // two deposits with one number are two notes with one inner; the number is counted in memory beside the store
  const make = async (store) => {
    const chain = fakeChain(), root = new Uint8Array(32).fill(5), keys = poolKeys(root, { chainId: CHAIN, pool: POOL });
    chain.shield(5n, UNITS, keys.depositInner(0));
    const w = createPoolV2Wallet({ root, chainId: CHAIN, pool: POOL, deployBlock: 3n, rpc: chain.rpc, relay: stubRelay(), prove: stubProve, relayers: [RELAYER], layout: 'bls', ...(store ? { store } : {}) });
    await w.sync();
    return { w, keys };
  };
  const refuses = { get() { throw new Error('SecurityError'); }, set() { throw new Error('QuotaExceededError'); }, remove() { throw new Error('SecurityError'); } };
  for (const store of [null, refuses]) {
    const { w, keys } = await make(store);
    const a = w.shieldCall(ETH, 5n, 1n), b = w.reserveInner(), c = w.shieldCall(ETH, 5n, 1n);
    assert.deepEqual([a.deposit, b.deposit, c.deposit], [1, 2, 3]);
    assert.equal(b.inner, keys.depositInner(2));
    assert.equal(new Set([a.data, c.data]).size, 2, 'two shields, two inners');
    // the newest number comes back when its prompt was refused, and is handed out again
    w.releaseDeposit(3); assert.equal(w.nextDeposit(), 3);
    w.releaseDeposit(1); assert.equal(w.nextDeposit(), 3, 'only the newest');
  }
});

await t('escrow: terms the escrow would refuse, or that would shield to a note nobody holds, are refused before a proof', async () => {
  const now = 1_800_000_000, N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n, R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
  const base = { nowSecs: now, asset: ETH, units: UNITS, T: '02' + hex(E.xonlyOf(key('adaptor'))), deadline: now + ETH_FIRST_MIN_SECS + 60,
    claimInner: 777n, claimMemoHash: NO_MEMO, claimFallback: '0x' + '11'.repeat(20), refundInner: 888n, refundMemoHash: NO_MEMO, refundFallback: '0x' + '22'.repeat(20) };
  ethFirstLockExit(base);
  // a memo hash of zero is no memo's, and a fallback that is the pool or the escrow cannot be paid
  for (const k of ['claimMemoHash', 'refundMemoHash']) assert.throws(() => ethFirstLockExit({ ...base, [k]: 0n }), /memo hash is zero/);
  for (const k of ['claimFallback', 'refundFallback']) {
    assert.throws(() => ethFirstLockExit({ ...base, [k]: POOL, pool: POOL }), /takes its funds/);
    assert.throws(() => ethFirstLockExit({ ...base, [k]: ESCROW, escrow: ESCROW }), /takes its funds/);
  }
  // SwapEscrow.lock: BadTerms for an inner at or above the pool's R and for a zero fallback; an inner of zero it takes, into a note nobody can spend
  for (const bad of [0n, R, R + 5n]) {
    assert.throws(() => ethFirstLockExit({ ...base, claimInner: bad }), /claim side's note/);
    assert.throws(() => ethFirstLockExit({ ...base, refundInner: bad }), /refund side's note/);
  }
  ethFirstLockExit({ ...base, claimInner: R - 1n });
  for (const bad of ['0x' + '00'.repeat(20), null, '0x1234']) {
    assert.throws(() => ethFirstLockExit({ ...base, claimFallback: bad }), /names an Ethereum address/);
    assert.throws(() => ethFirstLockExit({ ...base, refundFallback: bad }), /names an Ethereum address/);
  }
  // a point of the curve whose x is not below the curve's order (SwapEscrow.lock: adaptorX >= N is BadTerms)
  // x^3 + 7 is a square for about half the x: the first such x from N on (a bounded search, so a mistake here cannot loop)
  const FP = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
  const pow = (b, e) => { let r = 1n; b %= FP; for (; e > 0n; e >>= 1n) { if (e & 1n) r = (r * b) % FP; b = (b * b) % FP; } return r; };
  let T = null;
  for (let x = N; x < N + 64n && !T; x++) if (pow(x ** 3n + 7n, (FP - 1n) / 2n) === 1n) T = '02' + x.toString(16).padStart(64, '0');
  assert.ok(T, 'a point whose x is at or above the curve order');
  assert.throws(() => ethFirstLockExit({ ...base, T }), /adaptor point is one the escrow does not take/);
});

await t('Bitcoin burn: the destination is the mint guest\'s, against answers made outside this code', async () => {
  // cast keccak over the layout gate_mint.rs pins ("the exact layout the dapp encoder must reproduce")
  const none = keccak_256(new Uint8Array());
  assert.equal(hex(none), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  assert.equal(hex(E.gateDestCommitment({ inner: 123456789012345678901234567890n, unitsOut: 990n })), '72c0b140e9bf0eb9a4199142ce7b5d7444ade44703ce4adc17986ad1eda78b03');
  // a memo is given as bytes (none, or 1,152 of them): 1,152 bytes of 0xab hash to 8013c0c5..., and the layout over that hash
  const memo = new Uint8Array(1152).fill(0xab);
  assert.equal(hex(keccak_256(memo)), '8013c0c5d5a357d9f0f6ad9ce6c8259895ad06de3510f19a2f5ccf4dc66e12bc');
  assert.equal(hex(E.gateDestCommitment({ inner: R - 1n, unitsOut: (1n << 64n) - 1n, memo, feeTo: '11'.repeat(20) })), 'ea6a5a4e3b800d5ca4096b6b21c05ce42811bdf69ff6377976539653626ee903');
  // a hash with no memo behind it is refused: the guest would prove the burn and the pool would refuse the mint (BadMemo)
  assert.throws(() => E.gateDestCommitment({ inner: R - 1n, unitsOut: (1n << 64n) - 1n, memoHash: 'ab'.repeat(32), feeTo: '11'.repeat(20) }), /can never be paid out/);
  assert.throws(() => E.gateDestCommitment({ inner: 5n, unitsOut: 9n, memo: new Uint8Array(18) }), /a memo is empty or 1152 bytes/);
  // the inner as 32 bytes is the same
  assert.equal(hex(E.gateDestCommitment({ inner: hexToBytes(w32(123456789012345678901234567890n)), unitsOut: 990n, memoHash: none, feeTo: new Uint8Array(20) })), '72c0b140e9bf0eb9a4199142ce7b5d7444ade44703ce4adc17986ad1eda78b03');
  // what the guest refuses is refused here: an inner that is not below R (or zero), no units
  for (const inner of [R, R + 5n, (1n << 256n) - 1n, 0n]) assert.throws(() => E.gateDestCommitment({ inner, unitsOut: 990n }), /inner is not a pool note's/);
  assert.throws(() => E.gateDestCommitment({ inner: 5n, unitsOut: 0n }), /units out/);
  assert.throws(() => E.gateDestCommitment({ inner: 5n, unitsOut: 1n << 64n }), /units out/);
  assert.throws(() => E.gateDestCommitment({ inner: 5n, unitsOut: 1n, feeTo: new Uint8Array(32) }), /20 bytes/);
});

await t('Bitcoin burn: the planner works the destination out for the pool note it pays, and what it burns can be minted', async () => {
  const keys = poolKeys(new Uint8Array(32).fill(5), { chainId: CHAIN, pool: POOL });
  const mint = { inner: keys.depositInner(0), unitsOut: 990n, memoHash: keccak_256(new Uint8Array()), feeTo: new Uint8Array(20) };
  const nt = note('burn for a mint', 0);
  const built = burn(nt, { mint }, 'fund mint');
  const r = E.relayBurns(built.raw, [asRelaySees(nt, 0)], CB);
  assert.ok(r.wholeTx);
  assert.ok(mintsFrom(r.burned[0], mint, TOTAL), 'the relay burns the note for a destination the mint guest rebuilds');
  // the defaults are no memo and anyone's fee
  const plain = E.prepareBurn({ chainBinding: CB, burns: [{ note: note('plain', 0), mint: { inner: mint.inner, unitsOut: 990n } }], carrierPriv: CARRIER, aux: AUX });
  assert.equal(hex(plain.items[0].dest), hex(gateDest(mint.inner, 990n, mint.memoHash, mint.feeTo)));
});

await t('Bitcoin burn: a destination that was not built here is not burned for, nor a mint nobody could prove', async () => {
  const keys = poolKeys(new Uint8Array(32).fill(5), { chainId: CHAIN, pool: POOL });
  const inner = keys.depositInner(0), w = { unitsOut: 990n, memoHash: keccak_256(new Uint8Array()), feeTo: new Uint8Array(20) };
  const plan = (how, nt = note('refused', 0)) => E.prepareBurn({ chainBinding: CB, burns: [{ note: nt, ...how }], carrierPriv: CARRIER, aux: AUX });
  // the audit's three: each was burned before, and none could be minted
  const wrong = [
    ['the pool note\'s inner itself', hexToBytes(w32(inner))],
    ['the commitment of an inner that is not below R', gateDest(R + 5n, w.unitsOut, w.memoHash, w.feeTo)],
    ['the commitment written with the units in little-endian', keccak_256(concatBytes(enc('tacit-gate-dest-v3'), hexToBytes(w32(inner)), u64be(w.unitsOut).reverse(), w.memoHash, w.feeTo))],
  ];
  for (const [what, dest] of wrong) assert.throws(() => plan({ dest }), /taken only with rawDest/, what);
  assert.throws(() => plan({}), /names the pool note it pays for/);
  assert.throws(() => plan({ dest: wrong[0][1], rawDest: true, mint: { inner, ...w } }), /names the pool note it pays for/);
  // an inner the pool would refuse cannot be named at all
  assert.throws(() => plan({ mint: { inner: R + 5n, ...w } }), /inner is not a pool note's/);
  // a mint needs the note's opening, and pays out no more than the note holds (gate_mint.rs: "units out exceeds the note's value", "does not open")
  assert.throws(() => plan({ mint: { inner, ...w, unitsOut: TOTAL + 1n } }), /no more than the burned note holds/);
  assert.throws(() => plan({ mint: { inner, ...w } }, { ...note('no opening', 0), units: undefined }), /gives the note's opening/);
  assert.throws(() => plan({ mint: { inner, ...w } }, { ...note('wrong units', 0), units: TOTAL + 1n }), /does not open/);
  assert.throws(() => plan({ mint: { inner, ...w } }, { ...note('wrong blinding', 0), blinding: BLIND + 1n }), /does not open/);
  // the note a cross-out minted has no blinding
  const zero0 = { ...note('minted by a cross-out', 0), commitment: pedersenCommit(TOTAL, 0n).toRawBytes(true), blinding: 0n };
  const zero = { ...zero0, leaf: leafOfNote(zero0, 0) };
  plan({ mint: { inner, ...w, unitsOut: TOTAL } }, zero);
  // said to be made elsewhere, any destination is still taken: the caller answers for it
  const raw = plan({ dest: wrong[0][1], rawDest: true });
  assert.equal(hex(raw.items[0].dest), hex(wrong[0][1]));
});

await t('Bitcoin burn: a bound note burned as an unbound one is refused when the wallet gives the leaf it found the note under', async () => {
  // the note is a 0x39's output (bound); the caller says 0. With the leaf, the planner sees the two disagree
  const truth = note('a bound note', 1), mint = { inner: 5n, unitsOut: 990n };
  assert.throws(() => E.prepareBurn({ chainBinding: CB, burns: [{ note: { ...truth, bound: 0, leaf: leafOfNote(truth, 1) }, mint }], carrierPriv: CARRIER, aux: AUX }), /not the leaf it was found under/);
  assert.throws(() => E.prepareBurn({ chainBinding: CB, burns: [{ note: { ...truth, bound: 1, leaf: leafOfNote(truth, 0) }, mint }], carrierPriv: CARRIER, aux: AUX }), /not the leaf it was found under/);
  // said rightly, it burns, and the relay records the burn for the note it knows
  const ok = E.relayBurns(burn({ ...truth, leaf: leafOfNote(truth, 1) }, { mint }, 'fund bound').raw, [asRelaySees(truth, 1)], CB);
  assert.equal(hex(ok.burned[0]), hex(E.gateDestCommitment(mint)));
  // without the leaf the planner has no other source for what the note is, and said wrongly the note would be retired with no burn:
  // a note with no leaf is refused, so the wallet keeps the leaf it found the note under
  const { leaf: _l, ...bare } = truth;
  assert.throws(() => E.prepareBurn({ chainBinding: CB, burns: [{ note: { ...bare, bound: 0 }, mint }], carrierPriv: CARRIER, aux: AUX }), /comes with the leaf it was found under/);
  assert.throws(() => E.prepareBurn({ chainBinding: CB, burns: [{ note: bare, mint }], carrierPriv: CARRIER, aux: AUX }), /comes with the leaf it was found under/);
});

done('exit-data');
