#!/usr/bin/env node
// header.mjs <rpc url> <block number>
// Prints the RLP encoding of an Ethereum block header, built from the node's JSON, one candidate a line: the fields up
// to requestsHash in their fixed order, then the two fields the Glamsterdam fork adds (blockAccessListHash,
// slotNumber) in either order when the block has both. `cast block --raw` of an older foundry leaves the newest
// fields out, and its header then does not hash to the block's hash. This script hashes nothing: the caller keeps the
// candidate whose keccak256 is the block's hash (`keep.sh` does) and uses no other.
const [rpc, num] = process.argv.slice(2);
if (!rpc || !/^[0-9]+$/.test(num || "")) { console.error("usage: header.mjs <rpc url> <block number>"); process.exit(1); }
const res = await fetch(rpc, { method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getBlockByNumber", params: ["0x" + BigInt(num).toString(16), false] }) });
const b = (await res.json()).result;
if (!b) { console.error("the node has no block " + num); process.exit(1); }
const bytes = (h) => Buffer.from(h.slice(2).length % 2 ? "0" + h.slice(2) : h.slice(2), "hex");
// a number is its big-endian bytes without leading zeros; zero is the empty string
const int = (h) => { const n = BigInt(h); return n === 0n ? Buffer.alloc(0) : bytes("0x" + n.toString(16)); };
const len = (n, base) => { if (n < 56) return Buffer.from([base + n]); const l = bytes("0x" + n.toString(16)); return Buffer.concat([Buffer.from([base + 55 + l.length]), l]); };
const item = (x) => (x.length === 1 && x[0] < 0x80 ? x : Buffer.concat([len(x.length, 0x80), x]));
const list = (xs) => { const body = Buffer.concat(xs.map(item)); return Buffer.concat([len(body.length, 0xc0), body]); };
const head = [bytes(b.parentHash), bytes(b.sha3Uncles), bytes(b.miner), bytes(b.stateRoot), bytes(b.transactionsRoot), bytes(b.receiptsRoot),
  bytes(b.logsBloom), int(b.difficulty), int(b.number), int(b.gasLimit), int(b.gasUsed), int(b.timestamp), bytes(b.extraData), bytes(b.mixHash), bytes(b.nonce)];
for (const [k, f] of [["baseFeePerGas", int], ["withdrawalsRoot", bytes], ["blobGasUsed", int], ["excessBlobGas", int], ["parentBeaconBlockRoot", bytes], ["requestsHash", bytes]])
  if (b[k] !== undefined && b[k] !== null) head.push(f(b[k]));
const later = [];
if (b.blockAccessListHash) later.push(bytes(b.blockAccessListHash));
if (b.slotNumber) later.push(int(b.slotNumber));
for (const o of later.length === 2 ? [[later[0], later[1]], [later[1], later[0]]] : [later]) console.log("0x" + list([...head, ...o]).toString("hex"));
