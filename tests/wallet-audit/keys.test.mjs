// Where the pool v2 keys come from, and what follows. Everything is derived from one 32-byte root (keys.js). For an Ethereum sign-in the
// root is HMAC-SHA256(key = the account's 65-byte personal_sign signature of a fixed public text, "tacit-v2-identity-root")
// (dapp/evm-wallet.js signV2Root, dapp/identity-message.js v2IdentityMessage): asked each visit, kept in the tab only.
//   - only an account that signs the same text the same way every time has one root, so the first opening on a device asks twice and keeps
//     a fingerprint of the root, a later one has to match it, and a smart-contract account is not opened at all (deriveV2Root);
//   - the text names no site, chain or account, so whoever is given that signature holds the wallet (STILL SO: by design);
//   - the nullifier key and the address are the same on every chain and pool, and a note's nullifier names neither: what keeps a note
//     copied into another pool from being a note there is its rho, which names the pool (memo.js).
//   node tests/wallet-audit/keys.test.mjs
import assert from 'node:assert/strict';
import { setMaxListeners } from 'node:events';
import { secp, sha256, keccak_256, hmac, bytesToHex as hex, hexToBytes } from '../../dapp/vendor/tacit-deps.min.js';
import { fakeChain, stubProve, stubRelay, RELAYER, ETH, t, done } from './harness.mjs';

secp.etc.hmacSha256Sync = (k, ...m) => hmac(sha256, k, secp.etc.concatBytes(...m));
globalThis.window = new EventTarget();
setMaxListeners(100, globalThis.window); // each wallet below announces itself, and each sign-in listens once
const ls = new Map();
globalThis.localStorage = { getItem: (k) => ls.get(k) ?? null, setItem: (k, v) => ls.set(k, String(v)), removeItem: (k) => ls.delete(k) };
const { prfBytesToScalar } = await import('../../dapp/prf-wallet.js');
const { makeEvmWallet } = await import('../../dapp/evm-wallet.js');
const { v2IdentityMessage } = await import('../../dapp/identity-message.js');
const { poolKeys } = await import('../../dapp/pool-v2/keys.js');
const { createPoolV2Wallet } = await import('../../dapp/pool-v2/wallet.js');
const { decodeTxCall } = await import('../../dapp/pool-v2/abi.js');
const { nullifierOf, leafOf, innerOf } = await import('../../dapp/pool-v2/model.js');
const { seal } = await import('../../dapp/pool-v2/memo.js');
const { WIDE_GAP } = await import('../../dapp/pool-v2/scan.js');

const enc = (s) => new TextEncoder().encode(s);
const deps = { secp, sha256, hmac, keccak256: keccak_256, bytesToHex: hex, hexToBytes, prfBytesToScalar, netName: 'mainnet' };
const CHAIN = 11155111n, POOL = '0x' + '79'.repeat(20);

// A browser wallet holding one key. `fresh`: it signs with a fresh nonce each time (an MPC or threshold signer, a device that mixes in the
// host's randomness against a leaking nonce): each signature is the account's, low-s and valid, and no two are the same bytes.
// `code`: what the chain holds at the account (a smart-contract wallet has code; an account that only delegates has the 23-byte marker).
const signs = [];
function browserWallet(privHex, opts = {}) {
  const priv = hexToBytes(privHex), addr = '0x' + hex(keccak_256(secp.getPublicKey(priv, false).slice(1)).slice(12));
  const provider = {
    async request({ method, params }) {
      if (method === 'eth_requestAccounts' || method === 'eth_accounts') return [addr];
      if (method === 'eth_chainId') return '0x1';
      if (method === 'eth_getCode' && opts.code != null) return opts.code;
      if (method === 'personal_sign') {
        const m = hexToBytes(params[0].slice(2));
        signs.push(new TextDecoder().decode(m));
        const s = secp.sign(keccak_256(new Uint8Array([...enc(`\x19Ethereum Signed Message:\n${m.length}`), ...m])), priv, opts.fresh ? { extraEntropy: true } : {});
        return '0x' + s.r.toString(16).padStart(64, '0') + s.s.toString(16).padStart(64, '0') + (27 + s.recovery).toString(16);
      }
      throw new Error('unexpected ' + method);
    },
    on() {},
  };
  const detail = { info: { uuid: 'uuid-' + privHex.slice(0, 4), name: 'W' + privHex.slice(0, 4), icon: '', rdns: 'test.w' + privHex.slice(0, 4) }, provider };
  window.addEventListener('eip6963:requestProvider', () => window.dispatchEvent(new CustomEvent('eip6963:announceProvider', { detail })));
  return { addr, provider, opts, pick: async (list) => list.find((w) => w.uuid === detail.info.uuid)?.uuid };
}
/** What this browser keeps about an account's v2 wallet: the names and values of every stored entry that names the account. */
const keptFor = (bw) => [...ls.entries()].filter(([k]) => k.toLowerCase().includes(bw.addr.slice(2).toLowerCase()));
const refused = (p, kind) => assert.rejects(p, (e) => { assert.equal(e.code, 'TACIT_V2_REFUSED'); assert.equal(e.kind, kind); assert.ok(e.said); assert.match(e.message, /PQ ID/); return true; });
const openV2 = (bw) => makeEvmWallet(deps).deriveV2Root({ pick: bw.pick, expect: bw.addr });
const poolWallet = (root, chain, { chainId = CHAIN, pool = POOL, relay = stubRelay({ fee: 10n }) } = {}) =>
  ({ relay, w: createPoolV2Wallet({ root, chainId, pool, deployBlock: 3n, rpc: chain.rpc, relay, prove: stubProve, relayers: [RELAYER], layout: 'bls' }) });

await t('control: an account that signs the same way every time opens the same wallet every visit; another account opens another', async () => {
  const a = browserWallet('11'.repeat(32)), b = browserWallet('22'.repeat(32));
  const r1 = await openV2(a), r2 = await openV2(a), rb = await openV2(b);
  assert.equal(hex(r1), hex(r2));
  assert.notEqual(hex(r1), hex(rb));
  assert.notEqual(poolKeys(r1).address, poolKeys(rb).address);
});

await t('an account whose signatures differ is not opened: no address is shown to shield to, and nothing is kept', async () => {
  const acct = browserWallet('33'.repeat(32), { fresh: true });
  // the first opening on a device asks twice: the two signatures give two roots, so there is no wallet this account could open again
  const before = signs.length;
  await refused(openV2(acct), 'unstable');
  assert.equal(signs.length - before, 2, 'asked twice, both for the same text');
  assert.equal(signs.at(-1), signs.at(-2));
  assert.deepEqual(keptFor(acct), [], 'no fingerprint was kept: the next try is a first opening again');
  await refused(openV2(acct), 'unstable');
  // (before: the one signature was taken as given, the page showed a wallet, and what was shielded to it could not be opened by any later
  // signature of the account)
});

await t('the first opening asks twice and keeps a fingerprint of the root; a later one asks once and has to match it', async () => {
  const acct = browserWallet('55'.repeat(32));
  let n = signs.length;
  const first = await openV2(acct);
  assert.equal(signs.length - n, 2);
  const kept = keptFor(acct);
  assert.equal(kept.length, 1);
  assert.match(kept[0][1], /^[0-9a-f]{32}$/);
  assert.ok(!hex(first).includes(kept[0][1]), 'what is kept is a fingerprint, not the root or a part of it');
  n = signs.length;
  assert.equal(hex(await openV2(acct)), hex(first));
  assert.equal(signs.length - n, 1, 'a later opening asks once');
  // the account's wallet now signs otherwise (new firmware, another signer for the same account): the root it gives is not the one that
  // holds what was shielded, so it is not opened, and the fingerprint stays
  acct.opts.fresh = true;
  await refused(openV2(acct), 'changed');
  assert.deepEqual(keptFor(acct), kept);
  acct.opts.fresh = false;
  assert.equal(hex(await openV2(acct)), hex(first), 'signing as before opens the same wallet');
});

await t('a smart-contract account is not opened, before it signs anything; an account that only delegates is', async () => {
  const safe = browserWallet('66'.repeat(32), { code: '0x6080604052348015600e575f5ffd5b50' });
  const n = signs.length;
  await refused(openV2(safe), 'contract');
  assert.equal(signs.length, n, 'nothing was asked of it');
  assert.deepEqual(keptFor(safe), []);
  // EIP-7702: the account's code is a pointer to a contract, and the key still signs for it
  const delegating = browserWallet('77'.repeat(32), { code: '0xef0100' + '5a'.repeat(20) });
  assert.equal((await openV2(delegating)).length, 32);
  // an account with no code, and a wallet that cannot say, open as before
  assert.equal((await openV2(browserWallet('88'.repeat(32), { code: '0x' }))).length, 32);
});

await t('STILL SO, by design: the text names no site, chain or account, so a page that is shown this one signature holds the wallet', async () => {
  const victim = browserWallet('44'.repeat(32));
  const root = await openV2(victim);
  const chain = fakeChain();
  const keys = poolKeys(root, { chainId: CHAIN, pool: POOL });
  chain.shield(5n, 5_000_000n, keys.depositInner(0));
  // the text is the same fixed bytes for every site and every account; nothing in it is the app's origin or the pool
  const text = v2IdentityMessage({ netName: 'mainnet' });
  assert.equal(signs.at(-1), text);
  assert.ok(!/https?:|tacit\.finance|0x[0-9a-f]{40}|chain/i.test(text));
  // another page asks the wallet for the same personal_sign (it needs nothing from Tacit's code to do so) ...
  const sig = await victim.provider.request({ method: 'personal_sign', params: ['0x' + hex(enc(text)), victim.addr] });
  const stolen = hmac(sha256, hexToBytes(sig.slice(2)), enc('tacit-v2-identity-root'));
  assert.equal(hex(stolen), hex(root));
  // ... and spends the note: the nullifier is the one the owner's own spend would publish
  const { w: thief, relay } = poolWallet(stolen, chain);
  await thief.sync();
  assert.equal(thief.balance(ETH), 5_000_000n);
  await thief.withdraw({ recipient: '0x' + '66'.repeat(20), asset: ETH, units: 4_999_990n });
  const { tx } = decodeTxCall(relay.sent[0].data);
  assert.equal(tx.recipient, '0x' + '66'.repeat(20));
  assert.equal(tx.nf[0], nullifierOf(keys.nk, leafOf(ETH, 5_000_000n, keys.depositInner(0)), 0n));
});

await t('one nullifier key on every chain and pool, but a note copied into another pool is no note there: its spend gives nothing away', async () => {
  const root = new Uint8Array(32).fill(7);
  const MAIN = { chainId: 1n, pool: '0x' + 'a1'.repeat(20) }, TEST = { chainId: CHAIN, pool: POOL };
  const onMain = poolKeys(root, MAIN), onTest = poolKeys(root, TEST);
  assert.equal(onMain.nk, onTest.nk); assert.equal(onMain.address, onTest.address); // STILL SO: one key and one address everywhere
  // someone pays the person on the first pool: they make the note, so they know its value and its inner (the memo is theirs)
  const { memo, s } = seal({ npk: onMain.npk, scan: onMain.scan, ek: onMain.ek }, 3_000_000n, new Uint8Array(32).fill(1));
  const leaf = leafOf(ETH, 3_000_000n, innerOf(onMain.npk, onMain.memoRho(s)));
  const main = fakeChain(), test = fakeChain();
  const fill = (c, k) => { for (let i = 0; i < k; i++) c.transact(4n, { nf: [900n + BigInt(i), 0n], out: [5000n + BigInt(i), 0n] }); };
  fill(main, 3); main.transact(5n, { nf: [77n, 0n], out: [leaf, 0n], memo0: memo });
  // the same payer makes the same output on the other pool (a test network: it costs nothing), after as many leaves, with the same memo
  fill(test, 3); test.transact(5n, { nf: [78n, 0n], out: [leaf, 0n], memo0: memo });
  const a = poolWallet(root, main, MAIN), b = poolWallet(root, test, TEST);
  await a.w.sync(); await b.w.sync();
  assert.equal(a.w.balance(ETH), 3_000_000n);
  assert.equal(b.w.balance(ETH), 0n, 'the memo opens there too, but the leaf beside it is not the note it makes in that pool: nothing to spend');
  // the payer makes the note that IS the wallet's on the test pool with the same memo: another leaf, so another nullifier
  const leafThere = leafOf(ETH, 3_000_000n, innerOf(onTest.npk, onTest.memoRho(s)));
  assert.notEqual(leafThere, leaf);
  test.transact(6n, { nf: [79n, 0n], out: [leafThere, 0n], memo0: memo }); test.head = 11n; // at another index, as it must be
  const there = fakeChain();
  fill(there, 3); there.transact(5n, { nf: [78n, 0n], out: [leafThere, 0n], memo0: memo }); // and a pool where it sits at the very index of the first
  const c = poolWallet(root, there, TEST);
  await b.w.sync(); await c.w.sync();
  assert.equal(b.w.balance(ETH), 3_000_000n); assert.equal(c.w.balance(ETH), 3_000_000n);
  await c.w.withdraw({ recipient: '0x' + '31'.repeat(20), asset: ETH, units: 1_000_000n });
  const seen = decodeTxCall(c.relay.sent[0].data).tx.nf[0];
  await a.w.withdraw({ recipient: '0x' + '55'.repeat(20), asset: ETH, units: 2_000_000n });
  const real = decodeTxCall(a.relay.sent[0].data).tx;
  assert.notEqual(real.nf[0], seen, 'the spend of the note in one pool and of its like in the other carry different nullifiers');
  assert.equal(real.nf[0], nullifierOf(onMain.nk, leaf, 6n));
  // a note the wallet numbered itself (a deposit) does not copy either: its inner is bound to the chain and pool
  assert.notEqual(onMain.depositInner(0), onTest.depositInner(0));
});

await t('the first preview keeps its own rule, and no other pool reads a note by it', async () => {
  const { POOL_V2_DEPLOYMENTS, deploymentConfig, pinProblems, memoRhoOf } = await import('../../dapp/pool-v2/deployments.js');
  const { rhoOf } = await import('../../dapp/pool-v2/memo.js');
  // the pinned Sepolia preview (a test key, nothing of value) is the one entry whose notes' rho names no pool
  const unbound = Object.values(POOL_V2_DEPLOYMENTS).filter((d) => d.memoRho === 'unbound');
  assert.deepEqual(unbound.map((d) => [d.chainId, d.verifier]), [[11155111, 'dev']]);
  assert.equal(deploymentConfig(11155111).memoRho, 'unbound');
  // an entry that is not a dev preview cannot ask for it: the card does not take such an entry
  const real = { chainId: 1, deployBlock: 1, verifier: 'ceremony', contracts: { pool: '0x' + 'a1'.repeat(20) }, keeper: 'https://keeper.invalid', // a mainnet entry names a keeper for its chain reads
    relayers: [RELAYER], wasmSha256: 'aa'.repeat(32), zkeySha256: 'bb'.repeat(32) };
  assert.deepEqual(pinProblems(real), []);
  assert.equal(deploymentConfig(1, { 1: real }).memoRho, 'bound');
  assert.deepEqual(pinProblems({ ...real, memoRho: 'unbound' }), ['memoRho']);
  assert.equal(deploymentConfig(1, { 1: { ...real, memoRho: 'unbound' } }), null);
  assert.throws(() => createPoolV2Wallet({ root: new Uint8Array(32), chainId: 1n, pool: real.contracts.pool, memoRho: 'none' }), /no memo rho rule/);
  // the card takes the rule from the pool it reads, not from the config that named the pool: a config for the preview pool that says
  // nothing of the rule (a test harness's, one kept for a test network) reads the preview's notes all the same, and no config can ask
  // for the preview's rule on another pool
  const pinned = POOL_V2_DEPLOYMENTS[11155111].contracts.pool;
  assert.equal(memoRhoOf({ chainId: '11155111', pool: pinned.toLowerCase() }), 'unbound');
  assert.equal(memoRhoOf({ chainId: 11155111n, pool: pinned, memoRho: 'bound' }), 'unbound');
  assert.equal(memoRhoOf({ chainId: '11155111', pool: '0x' + 'a1'.repeat(20), memoRho: 'unbound' }), 'bound');
  assert.equal(memoRhoOf({ chainId: '1', pool: pinned, memoRho: 'unbound' }), 'bound', 'the same address on another chain is another pool');
  assert.equal(memoRhoOf({ chainId: 'x', pool: pinned }), 'bound'); assert.equal(memoRhoOf(), 'bound');
  const { readFileSync } = await import('node:fs');
  assert.match(readFileSync(new URL('../../dapp/pool-v2/card.js', import.meta.url), 'utf8'), /memoRho: memoRhoOf\(config\)/);
  // on the preview a wallet reads and makes notes by the old rule, so what is there stays in reach ...
  const root = new Uint8Array(32).fill(8), PREVIEW = { chainId: CHAIN, pool: POOL };
  const old = poolKeys(root, PREVIEW, { unboundRho: true });
  const { memo, s } = seal({ npk: old.npk, scan: old.scan, ek: old.ek }, 700n, new Uint8Array(32).fill(2));
  assert.equal(old.memoRho(s), rhoOf(s, null));
  const oldLeaf = leafOf(ETH, 700n, innerOf(old.npk, rhoOf(s, null)));
  const preview = fakeChain();
  preview.transact(5n, { nf: [77n, 0n], out: [oldLeaf, 0n], memo0: memo });
  const relay = stubRelay({ fee: 10n });
  const onPreview = createPoolV2Wallet({ root, ...PREVIEW, deployBlock: 3n, rpc: preview.rpc, relay, prove: stubProve, relayers: [RELAYER], layout: 'bls', memoRho: 'unbound' });
  await onPreview.sync();
  assert.equal(onPreview.balance(ETH), 700n);
  // ... and its change comes back by the same rule
  await onPreview.withdraw({ recipient: '0x' + '31'.repeat(20), asset: ETH, units: 100n });
  const { tx } = decodeTxCall(relay.sent[0].data);
  preview.transact(11n, { nf: tx.nf, out: tx.out, memo0: tx.memo0, memo1: tx.memo1 }); preview.head = 12n;
  await onPreview.sync();
  assert.equal(onPreview.balance(ETH), 700n - 100n - 10n);
  // ... while a pool that names itself in the rho does not take the same leaf and memo (the copy the other way round)
  const copy = fakeChain();
  copy.transact(5n, { nf: [78n, 0n], out: [oldLeaf, 0n], memo0: memo });
  const elsewhere = poolWallet(root, copy, { chainId: 1n, pool: '0x' + 'a1'.repeat(20) });
  await elsewhere.w.sync();
  assert.equal(elsewhere.w.balance(ETH), 0n);
  // and a spend refuses keys that are for another pool than the one it is in
  const { buildSpend } = await import('../../dapp/pool-v2/spend.js');
  const { Scanner } = await import('../../dapp/pool-v2/scan.js');
  await assert.rejects(buildSpend({ keys: old, scanner: new Scanner(old), chainId: 1n, pool: POOL, asset: ETH, exit: 1n, recipient: '0x' + '31'.repeat(20), prove: stubProve, layout: 'bls' }), /another pool than this spend/);
});

done('keys');
