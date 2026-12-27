// Controls for the spend: what was looked for and holds. The root a spend names is the pool's own at the block the scan reached (a node
// whose logs give another tree is refused before any proof), the path in the witness is the note's path in the pool's tree, a root that
// has since been left behind is still one the pool published, and change comes back to the wallet as a note the scan finds from the chain
// and the key alone.
//   node tests/wallet-audit/spend.test.mjs
import assert from 'node:assert/strict';
import { poolKeys } from '../../dapp/pool-v2/keys.js';
import { createPoolV2Wallet } from '../../dapp/pool-v2/wallet.js';
import { decodeTxCall } from '../../dapp/pool-v2/abi.js';
import { leafOf, innerOf, npkOf } from '../../dapp/pool-v2/model.js';
import { fakeChain, stubProve, stubRelay, RELAYER, ETH, t, done } from './harness.mjs';

const CHAIN = 11155111n, POOL = '0x' + '79'.repeat(20), ROOT = new Uint8Array(32).fill(5), TO = '0x' + '31'.repeat(20);
const keys = poolKeys(ROOT, { chainId: CHAIN, pool: POOL });
const other = poolKeys(new Uint8Array(32).fill(9), { chainId: CHAIN, pool: POOL });

/** A pool with other people's leaves around the wallet's two notes (40 and 700 units). */
function world() {
  const chain = fakeChain();
  for (let i = 0; i < 5; i++) chain.shield(4n, 11n + BigInt(i), other.depositInner(i));
  chain.shield(5n, 40n, keys.depositInner(0));
  for (let i = 5; i < 9; i++) chain.shield(6n, 11n + BigInt(i), other.depositInner(i));
  chain.shield(7n, 700n, keys.depositInner(1));
  chain.head = 8n;
  const relay = stubRelay({ fee: 10n }), inputs = [];
  const w = createPoolV2Wallet({ root: ROOT, chainId: CHAIN, pool: POOL, deployBlock: 3n, rpc: chain.rpc, relay, relayers: [RELAYER], layout: 'bls',
    prove: async (input) => { inputs.push(input); return stubProve(input); } });
  return { chain, relay, w, inputs };
}

await t('the root is the pool\'s at the block scanned, and each witness path is the note\'s path in the pool\'s tree', async () => {
  const { chain, relay, w, inputs } = world();
  await w.withdraw({ recipient: TO, asset: ETH, units: 720n }); // needs both notes: 720 + 10 of 740, 10 back as change
  const { tx } = decodeTxCall(relay.sent[0].data), input = inputs[0], tree = chain.treeAt(8n);
  assert.equal(tx.root, chain.rootAt(8n)); assert.equal(BigInt(input.root), tx.root);
  for (let i = 0; i < 2; i++) {
    const index = BigInt(input.inIndex[i]);
    const leaf = leafOf(ETH, BigInt(input.inV[i]), innerOf(npkOf(BigInt(input.inNk[i])), BigInt(input.inRho[i])));
    assert.equal(tree.levels[0].get(index), leaf, 'the witness opens the leaf that sits at that index');
    assert.deepEqual(input.inPath[i].map(BigInt), tree.path(index));
  }
  assert.deepEqual(new Set(input.inIndex.map(BigInt)), new Set([10n, 20n]));
  // value in = value out: 40 + 700 = 720 out + 10 fee + 10 change
  assert.equal(BigInt(input.inV[0]) + BigInt(input.inV[1]), BigInt(input.publicOut) + BigInt(input.outV[0]) + BigInt(input.outV[1]));
  assert.equal(BigInt(input.publicOut), 730n);
});

await t('change is not lost: it is a note of the wallet, found again from the chain and the key alone', async () => {
  const { chain, relay, w } = world();
  await w.withdraw({ recipient: TO, asset: ETH, units: 100n }); // the 700: 100 out, 10 fee, 590 back
  const { tx } = decodeTxCall(relay.sent[0].data);
  chain.transact(9n, tx); chain.head = 10n;
  await w.sync();
  assert.equal(w.balance(ETH), 630n, '740 - 100 - 10');
  // another device, with the root and nothing else
  const fresh = createPoolV2Wallet({ root: ROOT, chainId: CHAIN, pool: POOL, deployBlock: 3n, rpc: chain.rpc, relay: {}, prove: stubProve, layout: 'bls' });
  await fresh.sync();
  assert.equal(fresh.balance(ETH), 630n);
  assert.deepEqual(fresh.notes(ETH).map((n) => [n.v, n.how]).sort(), [[40n, 'deposit'], [590n, 'memo']]);
  // a payment to someone else and its change: both sides find theirs
  const { chain: c2, relay: r2, w: w2 } = world();
  await w2.send({ to: other.address, asset: ETH, units: 300n });
  c2.transact(9n, decodeTxCall(r2.sent[0].data).tx); c2.head = 10n;
  await w2.sync();
  assert.equal(w2.balance(ETH), 430n);
  const theirs = createPoolV2Wallet({ root: new Uint8Array(32).fill(9), chainId: CHAIN, pool: POOL, deployBlock: 3n, rpc: c2.rpc, relay: {}, prove: stubProve, layout: 'bls' });
  await theirs.sync();
  assert.equal(theirs.notes(ETH).filter((n) => n.how === 'memo').reduce((a, n) => a + n.v, 0n), 300n);
});

await t('a root left behind by later insertions is still one the pool published; the spend names it unchanged', async () => {
  const { chain, relay, w } = world();
  await w.withdraw({ recipient: TO, asset: ETH, units: 100n });
  const { tx } = decodeTxCall(relay.sent[0].data);
  const published = new Set();
  for (let i = 0; i < 6; i++) { chain.shield(9n + BigInt(i), 5n, other.depositInner(20 + i)); published.add(chain.rootAt(9n + BigInt(i))); }
  for (let b = 3n; b <= 8n; b++) published.add(chain.rootAt(b));
  assert.notEqual(tx.root, chain.rootAt(14n), 'not the latest root');
  assert.ok(published.has(tx.root), 'ShieldedPoolV2 keeps every root it published known');
});

await t('a node whose logs give another tree than the pool\'s root is refused twice, then the spend stops before any proof', async () => {
  const { chain, relay, w, inputs } = world();
  const honest = chain.getLogs;
  // one leaf in the middle is withheld: the logs after it do not follow the tree
  chain.getLogs = (from, to) => honest(from, to).filter((l) => !(BigInt(l.blockNumber) === 6n && BigInt(l.logIndex) === 7n));
  await assert.rejects(w.withdraw({ recipient: TO, asset: ETH, units: 100n }), /do not match the pool: nothing was spent/);
  // a node that withholds the tail (so the indices still follow) is caught by the root
  chain.getLogs = (from, to) => honest(from, to).filter((l) => BigInt(l.blockNumber) < 7n);
  await assert.rejects(w.withdraw({ recipient: TO, asset: ETH, units: 10n }), /do not match the pool: nothing was spent/);
  assert.equal(inputs.length, 0); assert.equal(relay.sent.length, 0);
});

done('spend');
