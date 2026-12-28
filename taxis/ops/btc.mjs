#!/usr/bin/env node
// Bitcoin reads for the txBTC scripts, from a Bitcoin Core node or an Esplora API. No dependencies (Node 18 or later).
//   BITCOIN_RPC=http://user:password@127.0.0.1:8332   a Bitcoin Core node (it needs -txindex for `proof` of a transaction
//                                                     that is not the wallet's), or
//   ESPLORA=https://<host>/api                          an Esplora API
//
//   btc.mjs tip                              the chain's height
//   btc.mjs headers <from> <to>              0x and the raw 80-byte headers of those heights, oldest first; each must name
//                                            the one before it as its parent
//   btc.mjs hash <height>                    the block hash at a height, in the byte order the header relay keeps (internal)
//   btc.mjs address <output key> <hrp>       the taproot address of a lock (hrp: bc, tb or bcrt)
//   btc.mjs proof <txid> <output key> <to>   what `TaxisSeatGate.deposit` takes for a payment: its block's height, its place
//                                            in the block, the output that pays the lock, the transaction without witness
//                                            data, the two merkle paths with the block's coinbase, and the headers from
//                                            the payment's block up to <to>: a height, or +N for N headers on top of
//                                            the payment's block
// Everything is recomputed here from the raw bytes: the txid from the stripped transaction, the merkle root from the
// block's txids against the header's, the header chain by its parent fields.
import { createHash } from 'node:crypto';

const sha = (b) => createHash('sha256').update(b).digest();
const dsha = (b) => sha(sha(b));
const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (s) => Buffer.from(s.replace(/^0x/, ''), 'hex');
const rev = (s) => hex(Buffer.from(unhex(s)).reverse());
const fail = (m) => { console.error(m); process.exit(1); };

const RPC = process.env.BITCOIN_RPC, API = process.env.ESPLORA;
if (!RPC && !API) fail('set BITCOIN_RPC (a Bitcoin Core node) or ESPLORA (an Esplora API)');

async function rpc(method, params = []) {
  const u = new URL(RPC);
  const auth = 'Basic ' + Buffer.from(decodeURIComponent(u.username) + ':' + decodeURIComponent(u.password)).toString('base64');
  u.username = ''; u.password = '';
  const r = await fetch(u, { method: 'POST', headers: { 'content-type': 'application/json', authorization: auth }, body: JSON.stringify({ jsonrpc: '1.0', id: 1, method, params }) });
  const j = await r.json();
  if (j.error) throw new Error(`${method}: ${j.error.message}`);
  return j.result;
}
async function api(path) {
  for (let attempt = 1; ; attempt++) {
    const r = await fetch(API.replace(/\/$/, '') + path, { headers: { 'user-agent': 'curl' } }).catch(() => null);
    if (r && r.ok) return (await r.text()).trim();
    if (attempt === 6) throw new Error(`could not fetch ${path}`);
    await new Promise((s) => setTimeout(s, attempt * 2000));
  }
}
const src = RPC ? {
  tip: () => rpc('getblockcount'),
  hashAt: (h) => rpc('getblockhash', [h]),
  header: (hash) => rpc('getblockheader', [hash, false]),
  txids: async (hash) => (await rpc('getblock', [hash, 1])).tx,
  where: async (txid) => { const t = await rpc('getrawtransaction', [txid, true]); return t.blockhash ? { hash: t.blockhash, height: (await rpc('getblockheader', [t.blockhash])).height } : null; },
  raw: (txid, hash) => rpc('getrawtransaction', [txid, false, hash]),
} : {
  tip: async () => Number(await api('/blocks/tip/height')),
  hashAt: (h) => api(`/block-height/${h}`),
  header: (hash) => api(`/block/${hash}/header`),
  txids: async (hash) => JSON.parse(await api(`/block/${hash}/txids`)),
  where: async (txid) => { const s = JSON.parse(await api(`/tx/${txid}/status`)); return s.confirmed ? { hash: s.block_hash, height: s.block_height } : null; },
  raw: (txid) => api(`/tx/${txid}/hex`),
};

// CompactSize at p: [value, next]
function varint(b, p) {
  const f = b[p];
  if (f < 0xfd) return [f, p + 1];
  if (f === 0xfd) return [b.readUInt16LE(p + 1), p + 3];
  if (f === 0xfe) return [b.readUInt32LE(p + 1), p + 5];
  fail('a count of nine bytes: not a transaction the locks contract reads');
}
// the transaction without its witness data (what its txid hashes), and its outputs
function strip(raw) {
  const b = unhex(raw);
  const segwit = b[4] === 0 && b[5] === 1;
  let p = segwit ? 6 : 4;
  const start = p;
  let [n, q] = varint(b, p); p = q;
  for (let i = 0; i < n; i++) { const [len, s] = varint(b, p + 36); p = s + len + 4; }
  const outs = [];
  [n, q] = varint(b, p); p = q;
  for (let i = 0; i < n; i++) { const value = b.readBigUInt64LE(p); const [len, s] = varint(b, p + 8); outs.push({ value, script: hex(b.subarray(s, s + len)) }); p = s + len; }
  const body = b.subarray(start, p);
  return { stripped: Buffer.concat([b.subarray(0, 4), body, b.subarray(b.length - 4)]), outs };
}
// the merkle path of leaf `index` and the root, over txids in internal byte order
function merkle(leaves, index) {
  const path = [];
  let level = leaves, i = index;
  while (level.length > 1) {
    if (level.length % 2) level = [...level, level[level.length - 1]];
    path.push(level[i ^ 1]);
    const next = [];
    for (let k = 0; k < level.length; k += 2) next.push(dsha(Buffer.concat([level[k], level[k + 1]])));
    level = next; i >>= 1;
  }
  return { path, root: level[0] };
}
async function headers(from, to) {
  const out = []; let prev = null;
  for (let h = from; h <= to; h++) {
    const hash = await src.hashAt(h), raw = unhex(await src.header(hash));
    if (raw.length !== 80 || hex(dsha(raw)) !== rev(hash)) fail(`the header at ${h} does not hash to ${hash}`);
    if (prev && hex(raw.subarray(4, 36)) !== prev) fail(`the header at ${h} does not name the block at ${h - 1} as its parent (a reorg while reading?)`);
    out.push(raw); prev = hex(dsha(raw));
  }
  return out;
}
// bech32m (BIP-350), for a witness version 1 program
function address(key, hrp) {
  const C = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l', G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  const polymod = (v) => { let c = 1; for (const x of v) { const b = c >>> 25; c = ((c & 0x1ffffff) << 5) ^ x; for (let i = 0; i < 5; i++) if ((b >>> i) & 1) c ^= G[i]; } return c >>> 0; };
  const data = [1]; let acc = 0, bits = 0;
  for (const byte of unhex(key)) { acc = (acc << 8) | byte; bits += 8; while (bits >= 5) { bits -= 5; data.push((acc >>> bits) & 31); } }
  if (bits) data.push((acc << (5 - bits)) & 31);
  const exp = [...hrp].map((c) => c.charCodeAt(0) >>> 5).concat([0], [...hrp].map((c) => c.charCodeAt(0) & 31));
  const mod = polymod([...exp, ...data, 0, 0, 0, 0, 0, 0]) ^ 0x2bc830a3;
  const check = [0, 1, 2, 3, 4, 5].map((i) => (mod >>> (5 * (5 - i))) & 31);
  return hrp + '1' + [...data, ...check].map((d) => C[d]).join('');
}

const [cmd, ...a] = process.argv.slice(2);
try {
  if (cmd === 'tip') console.log(await src.tip());
  else if (cmd === 'hash') console.log('0x' + rev(await src.hashAt(Number(a[0]))));
  else if (cmd === 'headers') console.log('0x' + (await headers(Number(a[0]), Number(a[1]))).map(hex).join(''));
  else if (cmd === 'address') { if (unhex(a[0]).length !== 32 || !a[1]) fail('address <output key: 64 hex> <hrp>'); console.log(address(a[0], a[1])); }
  else if (cmd === 'proof') {
    const [txid, key] = [a[0].replace(/^0x/, ''), a[1].replace(/^0x/, '').toLowerCase()];
    const at = await src.where(txid);
    if (!at) fail('the transaction is not in a block yet');
    // <to> is a height, or +N: N headers on top of the payment's block
    const to = /^\+\d+$/.test(a[2] ?? '') ? at.height + Number(a[2].slice(1)) : Number(a[2]);
    if (!(to >= at.height)) fail(`the last header's height ${a[2]} is below the payment's block ${at.height}`);
    if (to > await src.tip()) fail(`the chain is not at height ${to} yet (the payment is in block ${at.height})`);
    const ids = await src.txids(at.hash), index = ids.indexOf(txid);
    if (index <= 0) fail('the transaction is not in that block, or is its coinbase');
    const leaves = ids.map((t) => Buffer.from(unhex(t)).reverse());
    const run = await headers(at.height, to);
    const mine = merkle(leaves, index), first = merkle(leaves, 0);
    if (hex(mine.root) !== hex(run[0].subarray(36, 68))) fail('the block\'s txids do not hash to its header\'s merkle root');
    const tx = strip(await src.raw(txid, at.hash)), coinbase = strip(await src.raw(ids[0], at.hash));
    if (hex(Buffer.from(dsha(tx.stripped)).reverse()) !== txid) fail('the stripped transaction does not hash to the txid');
    if (hex(Buffer.from(dsha(coinbase.stripped)).reverse()) !== ids[0]) fail('the stripped coinbase does not hash to its txid');
    const vout = tx.outs.findIndex((o) => o.script === '5120' + key);
    if (vout < 0) fail('no output of the transaction pays OP_1 PUSH32 <output key>');
    console.log(`height=${at.height}`);
    console.log(`index=${index}`);
    console.log(`vout=${vout}`);
    console.log(`sats=${tx.outs[vout].value}`);
    console.log(`rawTx=0x${hex(tx.stripped)}`);
    console.log(`path=[${mine.path.map((x) => '0x' + hex(x)).join(',')}]`);
    console.log(`coinbase=0x${hex(coinbase.stripped)}`);
    console.log(`coinbasePath=[${first.path.map((x) => '0x' + hex(x)).join(',')}]`);
    console.log(`headers=0x${run.map(hex).join('')}`);
  } else fail('btc.mjs tip | hash <height> | headers <from> <to> | address <output key> <hrp> | proof <txid> <output key> <to height | +N>');
} catch (e) { fail(String(e.message || e)); }
