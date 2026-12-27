// Pool v2's two exits to Bitcoin, driven from the wallet (dapp/pool-v2/wallet.js crossOut and redeemToBitcoin) against the contracts on
// an anvil fork of Ethereum mainnet: chain id 1, mainnet's hardfork, its base fee, its EIP-4788 beacon roots.
//
// What runs, and what stands in:
//   - The fork is taken at the block forkpoint.json names (the block the state was built for), and block times advance one second a block
//     from there, so nothing here depends on this machine's clock. No gate here reads which fork the chain is on.
//   - The contracts are the ones contracts/poolv2/test/WalletForkState.t.sol built at chain id 1 for this block and time (the pool behind
//     DualMode over the pinned ceremony verifier, garnish runtime and zk stream; TaxisV2Adapter; BridgeGate; the seat gate, its
//     draw, locks and vault with one lock minted and escrowed). Their code and storage are loaded into the fork by anvil_setCode and
//     anvil_setStorageAt: they were not deployed by transactions here, nor by DeployPoolV2.s.sol. The lock was issued in that run with
//     the lifecycle test's stand-ins (header relay, TAC, the makers' share files); BridgeGate's SP1 verifier and header relay are mocks
//     (a cross-out reads neither). The seats contract and TAC at their mainnet addresses are mainnet's own, untouched.
//   - The wallet proves with the sealed ceremony key (WALLET_FORK_ZKEY, WALLET_FORK_WASM, held to their pins) and the garnish prover the
//     dapp serves; the relayer is the production API and sender (worker/src/index.js, fulfiller/pool-v2-relay.mjs) on this machine, in a
//     process of their own (relayer.mjs).
//   - The txBTC exit is sent twice. First from the person's own account (alice sends the wallet's call). Then, when this checkout's relayer
//     takes the adapter's redeemToBitcoin (worker/src/pool-v2-relay.js KIND_FN), the chain is taken back to before that exit (evm_snapshot,
//     evm_revert) and a wallet rebuilt from the root sends the same lock out through the relayer. The exit must be the lock's sats exactly and
//     the fee is paid in txBTC, so that second wallet is given more txBTC than the lock: units no lock backs, written by anvil_dealERC20 and
//     shielded through the adapter, standing in for what a wallet would hold of another lock. The relayer prices txBTC at a rate set here.
//   - Execution gas is metered by a TEST ONLY contract (Meter, as in tests/pool-v2-dualmode-stack.mjs), compiled here with solc 0.8.39
//     (POOL_V2_SOLC, else forge's svm copy) and placed by anvil_setCode: a spend's receipt cannot give it when the calldata floor binds.
//   - The Bitcoin side is judged by its own code: the cross-out recorded here and the wallet's 0x6F mint transaction go through the relay
//     crate's `run_relay` (tests/wallet-fork/crossout-judge), and an eth_getProof of the gate's redeemKeyOf
//     slot with the wallet's secret goes through the gate program's `check_burn_v2` (taxis/gate/core/tests/wallet_fork_burn.rs). Neither
//     program is proven in a zkVM here, no Bitcoin transaction is broadcast, and nothing mints back on Ethereum.
//
//   WALLET_FORK_RUN=<dir with addresses.json, state.json and forkpoint.json ({ exec: { number, hash, timestamp } })> WALLET_FORK_ZKEY=<final.zkey> WALLET_FORK_WASM=<transact.wasm> \
//     node tests/wallet-fork/exits-fork.mjs
//   WALLET_FORK_RPC: the node the fork reads (default https://eth.drpc.org; it has to serve state at the fork block). WALLET_FORK_NO_RUST=1 skips the two Rust judges (the run
//   then says so and fails nothing for them). Results: crossout.json, burn.json and result.json in the run directory.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as snarkjs from 'snarkjs';
import { createPoolV2Wallet } from '../../dapp/pool-v2/wallet.js';
import { makeRpc } from '../../dapp/pool-v2/scan.js';
import { makeRelay } from '../../dapp/pool-v2/relay.js';
import { makeProver } from '../../dapp/pool-v2/spend.js';
import { loadGarnish } from '../../dapp/pool-v2/garnish-loader.js';
import { proofShape, calldataTokens } from '../../dapp/pool-v2/dualmode.js';
import { KIND_FN, execOf, limitFor } from '../../worker/src/pool-v2-relay.js';
import { poolKeys } from '../../dapp/pool-v2/keys.js';
import { txCall, selector, word, topicOf, decodeTxCall } from '../../dapp/pool-v2/abi.js';
import { ASSET, toBytes } from '../../dapp/pool-v2/model.js';
import * as E from '../../dapp/pool-v2/btc-envelopes.js';
import { keccak_256, bytesToHex, hexToBytes, concatBytes } from '../../dapp/vendor/tacit-deps.min.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const RUN = process.env.WALLET_FORK_RUN, ZKEY = process.env.WALLET_FORK_ZKEY, WASM = process.env.WALLET_FORK_WASM;
const need = [RUN && join(RUN, 'addresses.json'), RUN && join(RUN, 'state.json'), RUN && join(RUN, 'forkpoint.json'), ZKEY, WASM];
if (need.some((f) => !f || !existsSync(f))) {
  console.log('skip wallet fork exits: set WALLET_FORK_RUN (addresses.json, state.json, forkpoint.json), WALLET_FORK_ZKEY and WALLET_FORK_WASM');
  process.exit(0);
}
const FORK_RPC = process.env.WALLET_FORK_RPC || 'https://eth.drpc.org';
const PORT = Number(process.env.PORT || 18731);
const sha = (b) => createHash('sha256').update(b).digest();
// the sealed key and its circuit (tools/pool-v2/make-fast-real-fixture.mjs PIN)
const PIN = { zkey: '4a126477b0c8d3d49dd6959738146ea05de0488c8bed21820117cf8815bde9e7', wasm: '8d473e20a0df75d4afc32db3a6ec0def283f11ab3d7aaeb98587bed38ed6c01e' };
assert.equal(sha(readFileSync(ZKEY)).toString('hex'), PIN.zkey, 'WALLET_FORK_ZKEY is not the sealed key');
assert.equal(sha(readFileSync(WASM)).toString('hex'), PIN.wasm, 'WALLET_FORK_WASM is not the pinned circuit');

const A = JSON.parse(readFileSync(join(RUN, 'addresses.json'), 'utf8'));
const STATE = JSON.parse(readFileSync(join(RUN, 'state.json'), 'utf8'));
const FP = JSON.parse(readFileSync(join(RUN, 'forkpoint.json'), 'utf8'));
const lc = (a) => String(a).toLowerCase();
const [pool, adapter, bridgeGate, taxisGate, lockNft, vault, classToken, alice] = ['pool', 'adapter', 'bridgeGate', 'taxisGate', 'lockNft', 'vault', 'classToken', 'alice'].map((k) => lc(A[k]));
const nftId = BigInt(A.nftId), classId = BigInt(A.classId), SATS = BigInt(A.sats), seed = lc(A.seed);
const UNIT = 10n ** 10n;
const hex = (b) => '0x' + bytesToHex(b);
const big = (x) => BigInt(x);
const q = (n) => '0x' + BigInt(n).toString(16);
const addr = (a) => lc(a).replace(/^0x/, '').padStart(64, '0');
const enc = new TextEncoder();
const u64be = (v) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(v)); return b; };
const le = (v, n) => { const b = new Uint8Array(n); let x = BigInt(v); for (let i = 0; i < n; i++) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
const keccak = (...parts) => keccak_256(concatBytes(...parts));
const ERR = Object.fromEntries(['InvalidProof()', 'Spent()', 'InvalidOpening()', 'NotOwner()', 'NotEscrowed()', 'WrongExit()', 'UnknownRoot()', 'NotCaller()']
  .map((e) => ['0x' + selector(e), e.slice(0, -2)]));

let n = 0;
const result = { checks: [], failed: [] };
const ok = (name) => { n++; result.checks.push(name); console.log(`ok - ${name}`); };
// a judgement whose failure is recorded and the run goes on, so that one run shows every one of them
const judge = async (name, f) => {
  try { const extra = await f(); ok(extra ? `${name}: ${extra}` : name); } catch (e) {
    result.failed.push({ name, why: String(e?.message || e).slice(0, 1200) });
    console.log(`NOT OK - ${name}\n    ${String(e?.message || e).slice(0, 1200).replace(/\n/g, '\n    ')}`);
  }
};
const t0 = Date.now();
const secs = (from) => `${((Date.now() - from) / 1000).toFixed(0)} s`;

// ── the fork ──
const url = `http://127.0.0.1:${PORT}`;
const anvil = spawn(join(homedir(), '.foundry/bin/anvil'), ['--fork-url', FORK_RPC, '--fork-block-number', String(FP.exec.number), '--hardfork', 'osaka',
  '--port', String(PORT), '--auto-impersonate', '--timeout', '30000', '--retries', '6', '--silent'], { stdio: 'ignore' });
const stopAnvil = () => { try { anvil.kill(); } catch {} };
process.on('exit', stopAnvil);
let rpcId = 0;
async function post(body) {
  const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  return r.json();
}
async function raw(method, params = []) {
  const j = await post({ jsonrpc: '2.0', id: ++rpcId, method, params });
  if (j.error) throw Object.assign(new Error(`${method}: ${j.error.message}`), { data: j.error.data, code: j.error.code });
  return j.result;
}
async function batch(calls) {
  const out = await post(calls.map(([method, params]) => ({ jsonrpc: '2.0', id: ++rpcId, method, params })));
  for (const j of out) if (j.error) throw new Error(`batch: ${j.error.message}`);
}
for (let i = 0; ; i++) {
  try { await raw('eth_chainId'); break; } catch { if (i > 300) throw new Error(`anvil did not start: is ${FORK_RPC} answering for block ${FP.exec.number}?`); await new Promise((r) => setTimeout(r, 200)); }
}
const call = (to, data, { from = null, block = 'latest', gas = null } = {}) => raw('eth_call', [{ to, data, ...(from ? { from } : {}), ...(gas ? { gas: q(gas) } : {}) }, block]);
// a call that has to revert: the error it reverts with (its name when it is one of ERR), or null when it does not revert
async function reverts(to, data, opts) {
  try { await call(to, data, opts); return null; } catch (e) {
    const d = typeof e.data === 'string' ? e.data : (String(e.message).match(/0x[0-9a-f]{8,}/i)?.[0] ?? '');
    return ERR[d.slice(0, 10)] ?? (d || String(e.message).slice(0, 120));
  }
}
async function send(from, to, data, { value = 0n, gas = 3_000_000, allowRevert = false } = {}) {
  const hash = await raw('eth_sendTransaction', [{ from, to, data, value: q(value), gas: q(gas) }]);
  let r = null;
  for (let i = 0; !r; i++) {
    r = await raw('eth_getTransactionReceipt', [hash]);
    if (!r) { if (i > 400) throw new Error(`no receipt for ${hash}`); await new Promise((done) => setTimeout(done, 50)); }
  }
  if (r.status !== '0x1' && !allowRevert) throw new Error(`transaction ${hash} reverted`);
  return r;
}
const view = (to, sig, args = '') => call(to, '0x' + selector(sig) + args);
const balance = async (a) => big(await raw('eth_getBalance', [a, 'latest']));
const head = () => raw('eth_getBlockByNumber', ['latest', false]);
const bytesOf = (r) => { const h = r.slice(2), len = Number(big('0x' + h.slice(64, 128))); return hexToBytes(h.slice(128, 128 + 2 * len)); };

{
  assert.equal(big(await raw('eth_chainId')), 1n, 'the fork is of Ethereum');
  const b = await head();
  assert.equal(Number(b.number), FP.exec.number);
  assert.equal(lc(b.hash), lc(FP.exec.hash), 'the fork block is the one the state was built for');
  assert.equal(Number(b.timestamp), FP.exec.timestamp);
  // block times advance a second a block, whatever this machine's clock says
  await raw('anvil_setBlockTimestampInterval', [1]);
  ok(`anvil forks Ethereum at block ${FP.exec.number} (${FP.exec.hash.slice(0, 18)}…), chain id 1, hardfork osaka, base fee ${Number(big(b.baseFeePerGas)) / 1e9} gwei`);
  result.fork = { rpc: FORK_RPC, block: FP.exec.number, hash: FP.exec.hash, timestamp: FP.exec.timestamp, baseFeeWei: String(big(b.baseFeePerGas)) };
}

// ── the contracts, loaded where the state-building run put them ──
{
  const FACTORY = '0x4e59b44847b379578588920ca78fbf26c0b4956c'; // the deterministic deployer: mainnet has it
  let accounts = 0, slots = 0;
  const calls = [];
  for (const [a, acc] of Object.entries(STATE)) {
    const there = await raw('eth_getCode', [a, 'latest']);
    if (lc(a) === FACTORY) { assert.equal(lc(there), lc(acc.code), "mainnet's deterministic deployer is the one the run used"); continue; }
    assert.equal(there, '0x', `mainnet has code at ${a}: the run's contract cannot be loaded there`);
    calls.push(['anvil_setCode', [a, acc.code]], ['anvil_setNonce', [a, acc.nonce]]);
    for (const [k, v] of Object.entries(acc.storage || {})) { calls.push(['anvil_setStorageAt', [a, k, v]]); slots++; }
    accounts++;
  }
  for (let i = 0; i < calls.length; i += 100) await batch(calls.slice(i, i + 100));
  // what the run left: one lock escrowed, alice holding its units, nothing shielded
  assert.equal(lc('0x' + (await view(adapter, 'gate()')).slice(26)), taxisGate);
  assert.equal(big(await view(adapter, 'commits()')), 1n);
  assert.equal(big(await view(vault, 'escrowed(uint256)', word(nftId))), 1n, 'the lock is in the vault');
  assert.equal(big(await view(vault, 'balanceOf(address,uint256)', addr(alice) + word(classId))), SATS, "alice holds the lock's units");
  assert.equal(big(await view(pool, 'held(uint256)', word(ASSET.TXBTC))), 0n);
  assert.equal(big(await view(taxisGate, 'redeemKeyOf(bytes32)', seed.slice(2))), 0n);
  assert.equal(big(await view(bridgeGate, 'crossOutCount()')), 0n);
  const seats = await raw('eth_getCode', ['0x000000000001c30175A9c8d3f72CD1b756FcD312', 'latest']);
  assert.ok(seats.length > 2, "the seats contract is mainnet's own");
  result.contracts = { pool, adapter, bridgeGate, taxisGate, lockNft, vault, classToken, verifier: lc(A.verifier), bls: lc(A.bls), garnish: lc(A.garnish), stream: lc(A.stream),
    loaded: { accounts, slots }, seatsCodeHash: hex(keccak_256(hexToBytes(seats.slice(2)))) };
  ok(`${accounts} contracts and ${slots} storage slots of the state-building run loaded into the fork (no mainnet code at any of their addresses); the lock ${String(nftId).slice(0, 10)}… of ${SATS} sats is escrowed and nothing is shielded`);
}

// ── a gas meter (TEST ONLY): the execution gas of one call, in a frame of its own ──
const tagged = (label) => '0x' + bytesToHex(sha(enc.encode(label))).slice(0, 40);
const METER = tagged('wallet fork test: gas meter'), NOBODY = tagged('wallet fork test: an account without code');
const METER_SRC = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Meter {
    function run(address to, bytes calldata data) external returns (uint256 used, bool ok) {
        bytes memory d = data;
        uint256 g = gasleft();
        (ok,) = to.call(d);
        used = g - gasleft();
    }
}
`;
let metered = false;
{
  const solc = [process.env.POOL_V2_SOLC, join(homedir(), 'Library/Application Support/svm/0.8.39/solc-0.8.39'), join(homedir(), '.svm/0.8.39/solc-0.8.39')].find((f) => f && existsSync(f));
  if (solc) {
    const r = spawnSync(solc, ['--bin-runtime', '--optimize', '-'], { input: METER_SRC, encoding: 'utf8' });
    const code = String(r.stdout || '').split('\n').map((l) => l.trim()).find((l) => /^[0-9a-f]{40,}$/.test(l));
    assert.ok(r.status === 0 && code, `solc did not build the meter: ${r.stderr}`);
    for (const a of [METER, NOBODY]) assert.equal(await raw('eth_getCode', [a, 'latest']), '0x');
    await raw('anvil_setCode', [METER, '0x' + code]);
    metered = true;
  }
}
/** Execution gas of `data` sent to `to` as the chain was at `block`: the meter's frame, less the same data sent to an account without code. */
async function execGas(to, data, block) {
  const body = data.slice(2);
  const run = (t) => '0x' + selector('run(address,bytes)') + addr(t) + word(64) + word(body.length / 2) + body.padEnd(Math.ceil(body.length / 64) * 64, '0');
  const one = async (t) => { const r = (await call(METER, run(t), { block, gas: 16_000_000 })).slice(2); return { used: big('0x' + r.slice(0, 64)), ok: big('0x' + r.slice(64, 128)) === 1n }; };
  const a = await one(to), b = await one(NOBODY);
  assert.ok(a.ok, 'the metered call goes through');
  return a.used - b.used;
}
/**
 * What a landed spend's gas was made of (EIP-7623: 21,000 + max(4 x tokens + execution, 10 x tokens)) and what the relayer's table prices
 * its shape at (worker/src/pool-v2-relay.js execOf, limitFor). Asked while the block before it is still there.
 */
async function gasReport(kind, hash) {
  const txn = await raw('eth_getTransactionByHash', [hash]), rc = await raw('eth_getTransactionReceipt', [hash]);
  const tokens = BigInt(calldataTokens(txn.input)), floor = 21_000n + 10n * tokens, used = big(rc.gasUsed);
  const outs = decodeTxCall(txn.input).tx.out.filter((x) => BigInt(x) !== 0n).length;
  const exec = metered ? await execGas(txn.to, txn.input, q(big(rc.blockNumber) - 1n)) : null;
  const g = { kind, outs, bytes: (txn.input.length - 2) / 2, tokens, used, floor, floorBinds: used === floor, exec, standard: exec == null ? null : 21_000n + 4n * tokens + exec,
    tableExec: execOf(null, kind, outs, 'fast'), tableLimit: limitFor(null, kind, outs, 'fast', { tokens: Number(tokens) }), limit: big(txn.gas) };
  if (exec != null) {
    // what the chain charged is what the rule gives for the metered execution (refunds aside)
    if (g.standard <= floor) assert.equal(used, floor, 'the calldata floor binds');
    else assert.ok(used <= g.standard && used * 100n >= g.standard * 95n, `gas used ${used} against 21,000 + 4 x tokens + execution = ${g.standard}`);
    assert.ok(g.limit >= g.standard, 'the gas limit left room for the execution');
  }
  return g;
}
const num = (x) => Number(x).toLocaleString('en-US');
const gasLine = (g) => (g.exec == null ? `${num(g.used)} gas` : `${num(g.used)} gas: ${num(g.tokens)} calldata tokens, ${num(g.exec)} execution, so ${g.floorBinds ? 'the calldata floor binds' : 'execution binds'}`);
result.gas = {};

// ── the relayer as it runs in production, over this fork, in a process of its own (tests/wallet-fork/relayer.mjs) ──
async function startRelay() {
  const child = spawn(process.execPath, [join(ROOT, 'tests/wallet-fork/relayer.mjs'), url, pool, bridgeGate, adapter], { stdio: ['ignore', 'pipe', 'inherit'] });
  const stop = () => { try { child.kill(); } catch {} };
  process.on('exit', stop);
  const line = await new Promise((done, fail) => {
    let buf = '';
    child.stdout.on('data', (d) => { buf += d; const i = buf.indexOf('\n'); if (i >= 0) done(buf.slice(0, i)); });
    child.on('exit', (c) => fail(new Error(`the relayer process ended (${c}) before it was ready`)));
  });
  return { ...JSON.parse(line), stop };
}
const R = await startRelay();
const relay = makeRelay({ api: R.api, chainId: 1, fetchImpl: (u, i) => fetch(u, i) });
{
  const info = await relay.info();
  assert.equal(lc(info.relayer), R.relayer);
  assert.equal(lc(info.contracts.adapter), adapter);
  assert.equal(lc(info.contracts.gate), bridgeGate);
  ok(`the production relay API and sender run over the fork (relayer ${R.relayer}; contracts: pool, bridge gate, txBTC adapter)`);
}

// ── the wallet ──
const D = new URL('../../dapp/pool-v2/garnish/', import.meta.url);
const garnish = await loadGarnish({ fetchBytes: async (name) => new Uint8Array(readFileSync(new URL(name, D))) });
const prove = makeProver({ snarkjs, wasm: WASM, zkey: ZKEY, singleThread: true });
const walletRoot = new Uint8Array(sha(enc.encode('wallet fork test: the wallet root')));
const kept = new Map();
const store = { get: (k) => kept.get(k) ?? null, set: (k, v) => { kept.set(k, v); }, remove: (k) => { kept.delete(k); } };
const shown = [];
const deployBlock = BigInt(FP.exec.number) + 1n;
const at = { chainId: 1n, pool };
const w = createPoolV2Wallet({
  root: walletRoot, ...at, deployBlock, rpc: makeRpc(url, (u, i) => fetch(u, i)), relay, prove, store, layout: 'dual', garnish, relayers: [R.relayer],
  txbtc: { asset: ASSET.TXBTC }, confirm: async (x) => { shown.push(x); return true; },
});
const accounts = await raw('eth_accounts');
const depositor = accounts[0];

// ── 1. ETH in, then out to Bitcoin through the bridge gate and the relayer ──
const SHIELD = 50_000_000n, CROSS = 10_000_000n; // 0.5 ETH in, 0.1 ETH crossed out
const btcPriv = new Uint8Array(sha(enc.encode('wallet fork test: the Bitcoin key the cross-out is minted to')));
const destKey = E.xonlyOf(btcPriv);
let crossing = null;
{
  // no deposit number is handed out before the wallet has read the pool once
  await w.sync();
  assert.equal(await w.checkShield(ASSET.ETH, UNIT), true);
  const c = w.shieldCall(ASSET.ETH, SHIELD, UNIT);
  await send(depositor, c.to, c.data, { value: c.value, gas: 2_000_000 });
  await w.sync();
  assert.equal(w.balance(ASSET.ETH), SHIELD);
  ok(`the wallet shields ${Number(SHIELD * UNIT) / 1e18} ETH and its scan finds the note`);

  const before = { gate: await balance(bridgeGate), pool: await balance(pool), relayer: await balance(R.relayer) };
  const t = Date.now();
  // a key that is not the wallet's own is taken only beside its holder's signature for this chain, pool and gate (wallet.js crossOut)
  await assert.rejects(w.crossOut({ gate: bridgeGate, units: CROSS, destKey }), /needs that key's signature/);
  assert.equal(shown.length, 0, 'refused before anything was put to the person');
  const sent = await w.crossOut({ gate: bridgeGate, units: CROSS, destKey, destProof: E.crossoutKeyProof({ ...at, gate: bridgeGate, priv: btcPriv }) });
  const proved = secs(t);
  assert.equal(proofShape(sent.tx.proof).mode, 'fast', 'a fast proof: the sealed-key BLS proof and a garnish packet');
  const st = await sent.settled({ timeoutMs: 600_000 });
  assert.equal(st.state, 'landed', JSON.stringify(st));
  const rc = await raw('eth_getTransactionReceipt', [st.txHash]);
  const txn = await raw('eth_getTransactionByHash', [st.txHash]);
  const blk = await raw('eth_getBlockByNumber', [rc.blockNumber, false]);
  assert.equal(lc(txn.from), R.relayer, 'the relayer sent it');
  assert.equal(lc(txn.to), bridgeGate);
  assert.equal(decodeTxCall(txn.input).fn, 'crossOut');
  // what the person was shown is what the proof binds
  const s = shown.at(-1);
  assert.equal(shown.length, 1);
  assert.deepEqual({ fn: s.fn, amount: s.amount, asset: s.asset, recipient: lc(s.recipient), relayer: lc(s.relayer), fee: s.fee, bitcoinKey: s.bitcoinKey, ownBitcoinKey: s.ownBitcoinKey },
    { fn: 'crossOut', amount: CROSS, asset: ASSET.ETH, recipient: bridgeGate, relayer: R.relayer, fee: sent.fee, bitcoinKey: bytesToHex(destKey), ownBitcoinKey: false });
  assert.equal(big(sent.tx.fee), s.fee);
  assert.equal(big(sent.tx.exit), CROSS);
  // the gate's record, read back
  const log = rc.logs.find((l) => lc(l.address) === bridgeGate && l.topics[0] === topicOf('CrossOutRecorded(bytes32,bytes32,bytes32,uint64)'));
  assert.ok(log, 'CrossOutRecorded');
  const claimId = log.topics[1], bridgeId = log.topics[2], dest = '0x' + log.data.slice(2, 66), units = big('0x' + log.data.slice(66, 130));
  const time = big(blk.timestamp);
  const nf0 = hexToBytes(word(sent.tx.nf[0]));
  assert.equal(units, CROSS);
  assert.equal(bridgeId, await view(bridgeGate, 'bridgeIdFor(address)', word(0)));
  assert.equal(big(await view(bridgeGate, 'poolAssetOf(bytes32)', bridgeId.slice(2))), ASSET.ETH, 'the first cross-out records the asset for the mints');
  assert.equal(bridgeId, lc(A.ethBridgeId), "the gate's own bridgeIdFor(0), from the state-building run");
  assert.equal(big(await view(bridgeGate, 'escrowUnits(bytes32)', bridgeId.slice(2))), CROSS, 'the gate escrows the units');
  assert.equal(big(await view(bridgeGate, 'crossOutCount()')), 1n);
  const hashAt1 = await view(bridgeGate, 'crossOutHashAt(uint256)', word(1));
  const after = { gate: await balance(bridgeGate), pool: await balance(pool), relayer: await balance(R.relayer) };
  const paid = big(rc.gasUsed) * big(rc.effectiveGasPrice);
  assert.equal(after.gate - before.gate, CROSS * UNIT, 'the gate holds the ETH');
  assert.equal(before.pool - after.pool, (CROSS + sent.fee) * UNIT, 'the pool paid the exit and the fee');
  assert.equal(after.relayer - before.relayer, sent.fee * UNIT - paid, 'the relayer got the fee and paid the gas');
  assert.ok(sent.fee * UNIT >= paid, 'the fee covers the gas');
  await w.sync();
  assert.equal(w.balance(ASSET.ETH), SHIELD - CROSS - sent.fee, 'the change note is found');
  result.gas.crossOut = await gasReport('gate', st.txHash);
  ok(`crossOut through the relayer lands on the fork (proved in ${proved}, ${gasLine(result.gas.crossOut)}; fee ${Number(sent.fee * UNIT) / 1e18} ETH for ${Number(paid) / 1e18} ETH of gas): the gate escrows ${Number(CROSS * UNIT) / 1e18} ETH, the wallet finds its change, and the confirmation showed the Bitcoin key, amount, fee and relayer the proof binds`);

  // the same values, worked out here from the chain's own definitions (BridgeGate.sol), not by the wallet's module
  const idHere = hex(sha(concatBytes(enc.encode('tacit-evm-token-v2'), u64be(1), hexToBytes(bridgeGate.slice(2)), new Uint8Array(20))));
  assert.equal(bridgeId, idHere, 'sha256("tacit-evm-token-v2" ‖ chain id ‖ gate ‖ token)');
  assert.equal(claimId, hex(keccak(Uint8Array.of(0, 1), hexToBytes(dest.slice(2)), nf0, hexToBytes(bridgeId.slice(2)))), 'claim id = keccak(1 ‖ destination ‖ nullifier ‖ bridge id)');
  const binding = keccak(hexToBytes(word(1)), hexToBytes(bridgeGate.slice(2)));
  assert.equal(hashAt1, hex(keccak(binding, new Uint8Array(32), hexToBytes(claimId.slice(2)), hexToBytes(dest.slice(2)), hexToBytes(bridgeId.slice(2)), u64be(units), u64be(time))), "the gate's running hash");
  ok('the gate\'s record read back: CrossOutRecorded, bridgeIdFor(0), the claim id and crossOutHashAt(1) are what BridgeGate.sol defines for this spend');

  // the proof binds the destination and the gate: the same spend with either changed is refused (asked of the block before it landed)
  const prev = q(big(rc.blockNumber) - 1n);
  const dataOf = (over) => txCall('crossOut', { ...sent.tx, ...over });
  assert.equal(await reverts(bridgeGate, dataOf({}), { block: prev, gas: 12_000_000 }), null, 'the spend as sent would have landed a block earlier too');
  const flipped = toBytes(sent.tx.exitData).slice(); flipped[31] ^= 1;
  const r1 = await reverts(bridgeGate, dataOf({ exitData: flipped }), { block: prev, gas: 12_000_000 });
  const r2 = await reverts(bridgeGate, dataOf({ exit: CROSS + 1n }), { block: prev, gas: 12_000_000 });
  assert.equal(r1, 'InvalidProof'); assert.equal(r2, 'InvalidProof');
  assert.equal(await reverts(bridgeGate, dataOf({}), { gas: 12_000_000 }), 'Spent', 'and it lands once');
  ok('the same spend with another destination or another amount reverts InvalidProof, and the spend itself lands once (Spent after)');

  // the mint the person makes on Bitcoin for this claim: the wallet's own builder, held to the destination the chain recorded
  const plan = E.prepareCrossoutMint({ asset: bridgeId, claimId, units, destKey, destCommitment: dest, carrierPriv: sha(enc.encode('wallet fork test: carrier')) });
  const fundPriv = new Uint8Array(sha(enc.encode('wallet fork test: funding')));
  const fund = (label, value) => ({ txid: bytesToHex(sha(enc.encode(`wallet fork test: ${label}`))), vout: 0, value, priv: fundPriv, type: 'p2wpkh' });
  const change = E.p2trScript(E.xonlyOf(fundPriv));
  const commit = E.buildCommitTx({ commits: [plan.commit], funding: [fund('fund', 200_000)], change: { value: 200_000 - plan.commit.value - 2_000, script: change } });
  // the builder holds the reveal to the guest's block time rule (exits.js crossoutMintReasons): this fork has no Bitcoin to read, so the
  // header times given are eleven two hours past the cross-out's Ethereum block, the earliest the rule passes, and before them it waits
  const at = { commitOutpoint: { txid: commit.txid, vout: 0 }, funding: [fund('fund 2', 3_000)], outputs: [{ value: 2_000, script: change }] };
  const admitted = (secs) => ({ genesisHeight: 0, tipHeight: 11, times: Array(11).fill(Number(time) + secs), entryTime: Number(time) });
  await assert.rejects(async () => E.buildCrossoutMintReveal(plan, { ...at, admission: admitted(7199) }), (e) => e.wait === true && /wait until the median time/.test(e.message));
  const reveal = E.buildCrossoutMintReveal(plan, { ...at, admission: admitted(7200) });
  crossing = { chainId: '1', gate: bridgeGate, bridgeId, claimId, destCommitment: dest, units: String(units), time: String(time), hashAt1, nullifier: hex(nf0),
    destKey: hex(destKey), mintTx: reveal.hex, mintTxid: reveal.txid, txHash: st.txHash, block: Number(rc.blockNumber), gasUsed: Number(rc.gasUsed), fee: String(sent.fee), relayer: R.relayer };
  writeFileSync(join(RUN, 'crossout.json'), JSON.stringify(crossing, null, 1) + '\n');
  result.crossOut = { ...crossing, mintTx: `${reveal.hex.length / 2} bytes`, proved };
}

// the two judges that are not this repository's JavaScript
const CARGO = existsSync(join(homedir(), '.cargo/bin/cargo')) ? join(homedir(), '.cargo/bin/cargo') : 'cargo';
function rust(dir, test, envName, file, expect) {
  if (process.env.WALLET_FORK_NO_RUST) return 'NOT RUN (WALLET_FORK_NO_RUST): the Bitcoin side was not judged';
  const r = spawnSync(CARGO, ['test', '--locked', '--test', test, '--', '--nocapture'], { cwd: join(ROOT, dir), env: { ...process.env, [envName]: file }, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  const out = `${r.stdout || ''}${r.stderr || ''}`;
  const line = out.split('\n').find((l) => l.startsWith(expect));
  if (r.status !== 0 || !line) throw new Error(out.split('\n').filter((l) => /panicked|assert|left|right|error|FAILED|nothing checked/.test(l)).slice(0, 12).join('\n') || out.slice(-800));
  return line.slice(expect.length).trim();
}
await judge("Bitcoin side of the cross-out, by the relay crate's own run_relay", () =>
  rust('tests/wallet-fork/crossout-judge', 'wallet_fork_crossout', 'WALLET_FORK_CROSSOUT', join(RUN, 'crossout.json'), 'wallet_fork_crossout:'));

// ── 2. txBTC in through the adapter, then out: the lock burned for a key only this wallet can open ──
const TAKES_EXIT = [].concat(KIND_FN.adapter).includes('redeemToBitcoin'); // whether this checkout's relayer knows TaxisV2Adapter's function
const EXTRA = 200_000n;                // txBTC units beyond the lock, for the relayer's fee (see the top of this file)
const TXBTC_WEI = BigInt(R.txbtcWei);  // what the relayer prices a txBTC unit at, in wei
let redeemed = null;
{
  await raw('anvil_setBalance', [alice, q(10n ** 19n)]);
  const { inner } = w.reserveInner();
  await send(alice, vault, '0x' + selector('safeTransferFrom(address,address,uint256,uint256,bytes)') + addr(alice) + addr(classToken) + word(classId) + word(SATS) + word(160) + word(0));
  await send(alice, classToken, '0x' + selector('approve(address,uint256)') + addr(adapter) + word(SATS));
  await send(alice, adapter, '0x' + selector('shieldIn(uint64,uint256,bytes)') + word(SATS) + word(inner) + word(96) + word(0), { gas: 2_500_000 });
  await w.sync();
  assert.equal(w.balance(ASSET.TXBTC), SATS);
  assert.equal(big(await view(pool, 'held(uint256)', word(ASSET.TXBTC))), SATS);
  ok(`alice wraps the lock's ${SATS} units and shields them through the adapter into a note of the wallet (a numbered deposit), which its scan finds`);

  // the statement the gate gives for the lock, and the same bytes laid out here from taxis/STATEMENT-v2.md
  const S = bytesOf(await view(taxisGate, 'gateValues(bytes32)', seed.slice(2)));
  const horizon = big(await view(taxisGate, 'HORIZON()'));
  const sHere = concatBytes(enc.encode('tacit-taxis-statement-v2'), le(2, 4), le(70, 4), le(1, 8), hexToBytes(taxisGate.slice(2)), hexToBytes(seed.slice(2)), le(1, 2), le(horizon, 8));
  assert.equal(bytesToHex(S), bytesToHex(sHere), 'gateValues(seed) is the kind 2 statement for chain 1, this gate and this lock');
  assert.equal(bytesToHex(S), lc(A.statement).slice(2));

  const chainNow = Number((await head()).timestamp);
  const expiry = chainNow + 3600;
  const t = Date.now();
  const before = shown.length;
  const out = await w.redeemToBitcoin({ adapter, gate: taxisGate, nftId, expiry, self: { from: alice }, now: chainNow * 1000 });
  const proved = secs(t);
  assert.equal(out.self, true);
  assert.equal(lc(out.call.to), adapter);
  assert.equal(decodeTxCall(out.call.data).fn, 'redeemToBitcoin');
  assert.equal(proofShape(out.tx.proof).mode, 'fast');
  const K = hex(out.redeemKey);
  // a spend sent from the person's own account is put to the wallet's confirmation too, with the lock it burns and the key
  assert.equal(shown.length, before + 1);
  const so = shown.at(-1);
  assert.deepEqual({ self: so.self, fn: so.fn, amount: so.amount, asset: so.asset, recipient: lc(so.recipient), relayer: lc(so.relayer), fee: so.fee, lock: so.lock, redeemKey: so.redeemKey },
    { self: true, fn: 'redeemToBitcoin', amount: SATS, asset: ASSET.TXBTC, recipient: adapter, relayer: lc(alice), fee: 0n, lock: nftId, redeemKey: K.slice(2) });
  // the exit data names the lock, the key and the expiry, and no Bitcoin key or fee
  assert.equal(bytesToHex(toBytes(out.tx.exitData)), word(nftId) + K.slice(2) + word(expiry) + word(0) + word(0));

  assert.equal(await reverts(adapter, out.call.data, { from: alice, gas: 12_000_000 }), null, 'the exit would land as sent');
  ok(`redeemToBitcoin proves the exit for the person's own account (${proved}), shows the lock and the key to be confirmed first, and the call would land on the fork`);

  // the production relayer and this exit: whether its table knows TaxisV2Adapter's function (the call made for alice's account pays no relayer)
  const refusal = await fetch(`${R.api}/pool-v2/relay/submit`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ chainId: '1', to: adapter, data: out.call.data }) });
  const said = await refusal.json().catch(() => null);
  result.relayerOnOwnAccountCall = { takesRedeemToBitcoin: TAKES_EXIT, status: refusal.status, error: said?.error ?? null };
  assert.equal(refusal.status, 400, JSON.stringify(said));
  if (TAKES_EXIT) {
    assert.match(String(said?.error), /does not pay this relayer/);
    ok(`the production relayer knows the adapter's redeemToBitcoin: the call made for alice's own account passes its function check and is refused only for what it lacks (HTTP 400 "${said.error}")`);
  } else {
    assert.match(String(said?.error), /adapter takes redeem,/);
    ok(`the production relayer refuses the wallet's txBTC exit: HTTP 400 "${said.error}" (worker/src/pool-v2-relay.js KIND_FN.adapter is 'redeem'; TaxisV2Adapter has redeemToBitcoin only)`);
  }

  // the proof binds the key: the same spend naming another key is refused
  const other = toBytes(out.tx.exitData).slice(); other[63] ^= 1;
  assert.equal(await reverts(adapter, txCall('redeemToBitcoin', { ...out.tx, exitData: other }), { from: alice, gas: 12_000_000 }), 'InvalidProof');
  assert.equal(await reverts(adapter, out.call.data, { from: alice, gas: 12_000_000 }), null, 'the spend as the wallet made it still lands');

  // the chain as it is here is kept, to send the same lock out a second time through the relayer
  const snapshot = TAKES_EXIT ? await raw('evm_snapshot') : null;
  // what an exit leaves, whoever sent it: the lock gone from the vault and burned, the key the wallet returned on the gate, the notes spent
  const left = async (rc, tx, held) => {
    const released = rc.logs.find((l) => lc(l.address) === taxisGate && l.topics[1] === seed);
    const exited = rc.logs.find((l) => lc(l.address) === adapter && l.topics[0] === topicOf('RedeemedToBitcoin(uint256,bytes32,uint256)'));
    assert.ok(released && exited, 'the gate released the lock and the adapter recorded the exit');
    assert.equal(big(exited.topics[1]), nftId);
    assert.equal('0x' + exited.data.slice(2, 66), K);
    const onChain = await view(taxisGate, 'redeemKeyOf(bytes32)', seed.slice(2));
    assert.equal(onChain, K, 'the gate recorded the key the wallet returned');
    assert.equal(big(await view(vault, 'escrowed(uint256)', word(nftId))), 0n, 'the lock left the vault');
    assert.notEqual(await reverts(lockNft, '0x' + selector('ownerOf(uint256)') + word(nftId)), null, 'the NFT is burned');
    assert.equal(big(await view(pool, 'held(uint256)', word(ASSET.TXBTC))), held, "the pool's txBTC");
    assert.equal(big(await view(vault, 'balanceOf(address,uint256)', addr(classToken) + word(classId))), 0n, "the class token holds none of the lock's units");
    for (const nf of tx.nf) if (BigInt(nf) !== 0n) assert.equal(big(await view(pool, 'spent(uint256)', word(nf))), 1n);
    return onChain;
  };

  const rc = await send(alice, out.call.to, out.call.data, { gas: 12_000_000 });
  const blk = await raw('eth_getBlockByNumber', [rc.blockNumber, false]);
  const onChain = await left(rc, out.tx, 0n);
  assert.equal(big(await view(classToken, 'totalSupply()')), 0n, 'no class token is left');
  // once: the adapter looks for the lock in the vault before it asks the pool, so the repeat stops there (the nullifier is spent as well)
  assert.equal(await reverts(adapter, out.call.data, { from: alice, gas: 12_000_000 }), 'NotEscrowed', 'it lands once');
  await w.sync();
  assert.equal(w.balance(ASSET.TXBTC), 0n);
  result.gas.ownAccountExit = await gasReport('adapter', rc.transactionHash);
  ok(`the exit sent from alice's account lands (${gasLine(result.gas.ownAccountExit)}): the NFT is burned, the vault, the pool and the class token hold nothing of it, redeemKeyOf(seed) is the key the wallet returned, and the same call reverts after (NotEscrowed)`);

  redeemed = { via: "the person's own account", K, S, onChain, horizon, txHash: rc.transactionHash, block: rc.blockNumber, stateRoot: blk.stateRoot, gasUsed: Number(rc.gasUsed), proved };
  result.ownAccountExit = { txHash: rc.transactionHash, block: Number(rc.blockNumber), gasUsed: Number(rc.gasUsed), redeemKey: K, proved };

  if (TAKES_EXIT) {
    // ── the same lock again, through the relayer: the chain goes back to before the exit, and a wallet rebuilt from the root sends it ──
    assert.equal(await raw('evm_revert', [snapshot]), true);
    assert.equal(big(await view(vault, 'escrowed(uint256)', word(nftId))), 1n, 'the lock is in the vault again');
    assert.equal(big(await view(taxisGate, 'redeemKeyOf(bytes32)', seed.slice(2))), 0n);
    const kept2 = new Map();
    const w2 = createPoolV2Wallet({
      root: walletRoot, ...at, deployBlock, rpc: makeRpc(url, (u, i) => fetch(u, i)), relay, prove, layout: 'dual', garnish, relayers: [R.relayer],
      store: { get: (k) => kept2.get(k) ?? null, set: (k, v) => { kept2.set(k, v); }, remove: (k) => { kept2.delete(k); } },
      txbtc: { asset: ASSET.TXBTC }, confirm: async (x) => { shown.push(x); return true; },
    });
    await w2.sync();
    assert.equal(w2.balance(ASSET.TXBTC), SATS, 'the rebuilt wallet finds the note again');
    const now2 = Number((await head()).timestamp) * 1000;
    const exit = (wallet) => wallet.redeemToBitcoin({ adapter, gate: taxisGate, nftId, expiry, maxFee: EXTRA, now: now2 });

    // the exit is the lock's sats exactly and the fee is paid in txBTC: one lock's units leave nothing to pay a relayer with
    let short = null;
    const asked = shown.length;
    try { await exit(w2); } catch (e) { short = String(e?.message || e); }
    assert.match(String(short), /holds none beyond the lock's own.*from your own account\. Nothing was sent\./, 'a wallet holding the lock\'s units alone cannot pay a relayer');
    assert.equal(shown.length, asked, 'and it is told before it is asked to confirm anything');
    result.oneLockThroughRelayer = { error: short };
    ok(`a wallet holding the lock's ${SATS} units and no more cannot send the exit through a relayer, and is told before it is asked to confirm: "${short}"`);

    // txBTC for the fee: units no lock backs, standing in for what the wallet would hold of another lock
    await raw('anvil_dealERC20', [alice, classToken, q(EXTRA)]);
    assert.equal(big(await view(classToken, 'balanceOf(address)', addr(alice))), EXTRA);
    const { inner: inner2 } = w2.reserveInner();
    await send(alice, classToken, '0x' + selector('approve(address,uint256)') + addr(adapter) + word(EXTRA));
    await send(alice, adapter, '0x' + selector('shieldIn(uint64,uint256,bytes)') + word(EXTRA) + word(inner2) + word(96) + word(0), { gas: 2_500_000 });
    await w2.sync();
    assert.equal(w2.balance(ASSET.TXBTC), SATS + EXTRA);

    const ethBefore = await balance(R.relayer), asked2 = shown.length;
    const t2 = Date.now();
    const sent = await exit(w2);
    const proved2 = secs(t2);
    assert.equal(hex(sent.redeemKey), K, 'the same key: it comes from the statement and the wallet\'s root, not from how the exit is sent');
    assert.equal(proofShape(sent.tx.proof).mode, 'fast');
    assert.equal(bytesToHex(toBytes(sent.tx.exitData)), word(nftId) + K.slice(2) + word(expiry) + word(0) + word(0));
    assert.equal(big(sent.tx.exit), SATS);
    assert.equal(big(sent.tx.fee), sent.fee);
    assert.ok(sent.fee > 0n && sent.fee <= EXTRA);
    // what the person was shown is what the proof binds
    const s2 = shown.at(-1);
    assert.equal(shown.length, asked2 + 1);
    assert.deepEqual({ fn: s2.fn, amount: s2.amount, asset: s2.asset, recipient: lc(s2.recipient), relayer: lc(s2.relayer), fee: s2.fee, lock: s2.lock, redeemKey: s2.redeemKey },
      { fn: 'redeemToBitcoin', amount: SATS, asset: ASSET.TXBTC, recipient: adapter, relayer: R.relayer, fee: sent.fee, lock: nftId, redeemKey: K.slice(2) });
    const st = await sent.settled({ timeoutMs: 600_000 });
    assert.equal(st.state, 'landed', JSON.stringify(st));
    const rc2 = await raw('eth_getTransactionReceipt', [st.txHash]);
    const txn2 = await raw('eth_getTransactionByHash', [st.txHash]);
    const blk2 = await raw('eth_getBlockByNumber', [rc2.blockNumber, false]);
    assert.equal(lc(txn2.from), R.relayer, 'the relayer sent it');
    assert.equal(lc(txn2.to), adapter);
    assert.equal(decodeTxCall(txn2.input).fn, 'redeemToBitcoin');
    const onChain2 = await left(rc2, sent.tx, EXTRA - sent.fee);
    const paid = big(rc2.gasUsed) * big(rc2.effectiveGasPrice);
    assert.equal(big(await view(classToken, 'balanceOf(address)', addr(R.relayer))), sent.fee, 'the relayer holds its fee in txBTC');
    assert.equal(ethBefore - (await balance(R.relayer)), paid, 'and paid the gas');
    assert.ok(sent.fee * TXBTC_WEI >= paid, 'the fee covers the gas at the rate the relayer prices txBTC at');
    await w2.sync();
    assert.equal(w2.balance(ASSET.TXBTC), EXTRA - sent.fee, 'the change note is found');
    result.gas.relayedExit = await gasReport('adapter', st.txHash);
    ok(`redeemToBitcoin through the relayer lands on the fork (the chain taken back to before the first exit; proved in ${proved2}, ${gasLine(result.gas.relayedExit)}; gas limit ${num(txn2.gas)}; fee ${sent.fee} txBTC units, ${Number(sent.fee * TXBTC_WEI) / 1e18} ETH at the test's rate, for ${Number(paid) / 1e18} ETH of gas): the lock is burned for the same key, the relayer holds the fee, the wallet finds its change, and the confirmation showed the lock, the key, the amount, the fee and the relayer`);

    redeemed = { via: 'the relayer', K, S, onChain: onChain2, horizon, txHash: st.txHash, block: rc2.blockNumber, stateRoot: blk2.stateRoot, gasUsed: Number(rc2.gasUsed), proved: proved2 };
    result.relayedExit = { txHash: st.txHash, block: Number(rc2.blockNumber), gasUsed: Number(rc2.gasUsed), gasLimit: Number(txn2.gas), fee: String(sent.fee), weiPerUnit: String(TXBTC_WEI), feeUnitsDealt: String(EXTRA), relayer: R.relayer, redeemKey: K, proved: proved2 };
  }
}

// the gas the relayer prices each shape at (its table's execution figure) against the execution metered here
await judge("the relayer's gas table bounds the execution gas metered on the fork", () => {
  if (!metered) return 'NOT MEASURED (no solc 0.8.39 for the meter: POOL_V2_SOLC)';
  const rows = Object.entries(result.gas);
  for (const [name, g] of rows) assert.ok(g.exec <= g.tableExec, `${name}: execution ${num(g.exec)} is over the ${num(g.tableExec)} the table prices a ${g.kind} spend with ${g.outs} notes out at`);
  return rows.map(([name, g]) => `${name} ${num(g.exec)} of ${num(g.tableExec)} (${g.outs} out)`).join('; ');
});

// the key on chain opens with a secret a wallet rebuilt from its root has again: the hash is taken here, with node's sha256
let preimage = null;
await judge('the key the burn recorded is sha256("tacit-taxis/redeem/v2" ‖ S ‖ r), r from a wallet rebuilt from its root', () => {
  preimage = poolKeys(walletRoot, at).redeemSecret(redeemed.S);
  const kHere = hex(sha(concatBytes(enc.encode('tacit-taxis/redeem/v2'), redeemed.S, preimage)));
  assert.equal(redeemed.onChain, kHere, 'redeemKeyOf(seed) on the fork');
  assert.notEqual(hex(sha(concatBytes(enc.encode('tacit-taxis/redeem/v2'), redeemed.S, poolKeys(new Uint8Array(32).fill(7), at).redeemSecret(redeemed.S)))), kHere, "another wallet's secret is another key");
  return redeemed.onChain;
});
await judge(`Bitcoin side of the txBTC exit (the one sent by ${redeemed.via}), by the gate program's own check_burn_v2 over the fork's storage proof`, async () => {
  const slot = hex(keccak(hexToBytes(seed.slice(2)), hexToBytes(word(7))));
  const proof = await raw('eth_getProof', [taxisGate, [slot], redeemed.block]);
  // a fork node keeps no whole state, so its header's state root is not one its proofs lead to: the root is the proof's own first node
  const stateRoot = hex(keccak_256(hexToBytes(proof.accountProof[0].slice(2))));
  const file = { stateRoot, headerStateRoot: redeemed.stateRoot, chainId: 1, gate: taxisGate, seed, lockVersion: 1, horizon: Number(redeemed.horizon), statement: hex(redeemed.S), proof, preimage: hex(preimage) };
  writeFileSync(join(RUN, 'burn.json'), JSON.stringify(file, null, 1) + '\n');
  result.txbtcExit = { judgedExit: redeemed.via, nftId: String(nftId), seed, statement: hex(redeemed.S), redeemKey: redeemed.onChain, txHash: redeemed.txHash, block: Number(redeemed.block), gasUsed: redeemed.gasUsed, proved: redeemed.proved,
    slot, stateRoot, headerStateRoot: redeemed.stateRoot, rootIsHeaders: stateRoot === redeemed.stateRoot };
  return rust('taxis/gate/core', 'wallet_fork_burn', 'WALLET_FORK_BURN', join(RUN, 'burn.json'), 'wallet_fork_burn:');
});

{
  const b = await head();
  result.end = { block: Number(b.number), timestamp: Number(b.timestamp), blocksMined: Number(b.number) - FP.exec.number };
}
result.tookSeconds = Math.round((Date.now() - t0) / 1000);
result.passed = n;
writeFileSync(join(RUN, 'result.json'), JSON.stringify(result, (k, v) => (typeof v === 'bigint' ? String(v) : v), 1) + '\n');
garnish.close();
R.stop();
await globalThis.curve_bls12381?.terminate?.();
stopAnvil();
if (result.failed.length) {
  console.log(`wallet fork exits: ${n} checks passed, ${result.failed.length} FAILED: ${result.failed.map((f) => f.name).join(' | ')}`);
  process.exit(1);
}
console.log(`wallet fork exits: ${n} checks passed in ${result.tookSeconds} s (${result.end.blocksMined} blocks mined on the fork)`);
process.exit(0);
