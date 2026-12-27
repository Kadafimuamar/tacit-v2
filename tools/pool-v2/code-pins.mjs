// Regenerates every pin of the deploy scripts that follows from this checkout's build, in one command:
//
//   (cd contracts/poolv2 && forge build) && node tools/pool-v2/code-pins.mjs
//
// 1. contracts/poolv2/script/CodePins.sol: keccak256 of the creation code of each contract the deploy scripts build from this
//    checkout's sources and that no other pin holds (the pool, DualMode and its slow leg, the Poseidon2 hasher and its three
//    parts, the swap escrow and router, the boxes, the txBTC adapter, the V2 deposit router, the bridge gate, its dual verifier
//    and its ancestry walker). On Ethereum mainnet the scripts refuse to deploy a creation code whose hash is not in that
//    file, so what lands is the build the table was made from, not whatever the operator's checkout compiles on the day.
//    Read from the build's artifacts (contracts/poolv2/out/<File>.sol/<Name>.json, `bytecode.object`: the creation code
//    without constructor arguments, the same bytes as `type(<Name>).creationCode`).
// 2. The two proof streams' pins, read from a landing in forge's own EVM (no RPC, no node, nothing sent anywhere):
//      script/DeployPoolV2.s.sol        SlowModePins.ZK_STREAM, ZK_STREAM_CODEHASH   (forge script ... --sig 'zkPins()')
//      script/DeployBridgeGateGen2.s.sol  BridgeGen2Pins.BATCH_STREAM_PIN, BATCH_STREAM_CODEHASH_PIN, RELAY_ZIREN_KEY_PIN,
//                                         MINT_ZIREN_KEY_PIN                          (forge script script/BridgeGen2Land.sol)
//    A stream's address is the CREATE2 address of its init code, the same on every chain, so the landing in forge's EVM gives
//    the address a real chain gives. (The batch landing, on forge's chain 31337, also rewrites
//    contracts/poolv2/slow-mode/pins-bridge-batch-v1.json, as it always does: byte-identical unless the stack moved.)
//
// The pins are made once, at the code lock, from a clean build of the locked tree, and reviewed like any other pin. The
// tests hold them to the build, so a stale pin fails the suite: test/ScriptCodePins.t.sol (the table),
// test/DeployPoolV2.t.sol test_theShippedZkPinIsTheVendoredStream (the pool's stream), test/slow/BridgeGen2RealGuests.t.sol
// (the batch stream and the two keys). tools/bridge-gen2/pin-streams.sh stays the fuller check of the batch pins: it lands
// on a local node under the transaction gas cap and publishes the smoke batch. Plain node, no packages; step 2 needs forge.
//
//   node tools/pool-v2/code-pins.mjs                    rewrite the table and the six stream pins
//   node tools/pool-v2/code-pins.mjs --check            write nothing to the scripts; exit 1 if any pin is not this build's
//   node tools/pool-v2/code-pins.mjs --code-only        the table alone (no forge)
//   node tools/pool-v2/code-pins.mjs --out <dir>        read the artifacts from another folder than contracts/poolv2/out
//   node tools/pool-v2/code-pins.mjs --forge-log <file> read step 2's values from saved output of its two forge commands
//                                                       (for a machine that has node and no forge)
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';

// constant name, artifact file, contract name: the order of the file
const PINNED = [
  ['SHIELDED_POOL_V2', 'ShieldedPoolV2.sol', 'ShieldedPoolV2'],
  ['DUAL_MODE', 'DualMode.sol', 'DualMode'],
  ['ZIREN_BLOCK_VERIFIER', 'ZirenBlockVerifier.sol', 'ZirenBlockVerifier'],
  ['POSEIDON2_HASHER', 'Poseidon2Hasher.sol', 'Poseidon2Hasher'],
  ['POSEIDON2_H2', 'Poseidon2Parts.sol', 'Poseidon2H2'],
  ['POSEIDON2_H3', 'Poseidon2Parts.sol', 'Poseidon2H3'],
  ['POSEIDON2_CLIMB', 'Poseidon2Parts.sol', 'Poseidon2Climb'],
  ['SWAP_ESCROW', 'SwapEscrow.sol', 'SwapEscrow'],
  ['SWAP_SHIELD_ROUTER', 'SwapShieldRouter.sol', 'SwapShieldRouter'],
  ['SHIELD_BOXES', 'ShieldBox.sol', 'ShieldBoxes'],
  ['TAXIS_V2_ADAPTER', 'TaxisV2Adapter.sol', 'TaxisV2Adapter'],
  ['V2_DEPOSIT_ROUTER', 'V2DepositRouter.sol', 'V2DepositRouter'],
  ['BRIDGE_GATE', 'BridgeGate.sol', 'BridgeGate'],
  ['BRIDGE_DUAL_VERIFIER', 'BridgeDualVerifier.sol', 'BridgeDualVerifier'],
  ['GATE_ANCESTRY', 'GateAncestry.sol', 'GateAncestry'],
];

// Keccak-256 (the EVM's hash: the original Keccak padding 0x01, not SHA3-256's 0x06, which is why node:crypto does not serve)
const MASK = (1n << 64n) - 1n;
const ROUND = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n, 0x000000000000808bn, 0x0000000080000001n,
  0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n,
  0x000000000000800an, 0x800000008000000an, 0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
const rotl = (x, n) => (n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK);
function permute(s) {
  for (let round = 0; round < 24; round++) {
    const c = [0, 1, 2, 3, 4].map((x) => s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20]);
    for (let x = 0; x < 5; x++) {
      const d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
      for (let y = 0; y < 25; y += 5) s[x + y] ^= d;
    }
    const b = new Array(25);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(s[x + 5 * y], ROT[x + 5 * y]);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 25; y += 5) s[x + y] = b[x + y] ^ (~b[((x + 1) % 5) + y] & MASK & b[((x + 2) % 5) + y]);
    s[0] ^= ROUND[round];
  }
}
export function keccak256(bytes) {
  const rate = 136;
  const padded = new Uint8Array(Math.ceil((bytes.length + 1) / rate) * rate);
  padded.set(bytes);
  padded[bytes.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;
  const s = new Array(25).fill(0n);
  const view = new DataView(padded.buffer);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) s[i] ^= view.getBigUint64(off + 8 * i, true);
    permute(s);
  }
  const out = new DataView(new ArrayBuffer(32));
  for (let i = 0; i < 4; i++) out.setBigUint64(8 * i, s[i], true);
  return '0x' + Buffer.from(out.buffer).toString('hex');
}
// the generator does not write a table with a hash function it has not checked: the empty input, "abc", and inputs that end one
// byte short of a block, on a block's edge, and several blocks long (`cast keccak` gave the last three)
const KNOWN = [
  ['', '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'],
  ['abc', '0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45'],
  ['a'.repeat(135), '0x34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446'],
  ['a'.repeat(136), '0xa6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e'],
  ['b'.repeat(1000), '0x70cd71701ef057f124b9f04c2204cea92c2ec7d250ad4183b9953e4b78fb5c33'],
];
for (const [text, want] of KNOWN) {
  if (keccak256(Buffer.from(text)) !== want) { console.error(`code-pins: the built-in keccak256 is wrong on ${text.length} bytes of input`); process.exit(2); }
}

const args = process.argv.slice(2);
const flag = (n) => args.includes(n);
const valueOf = (n) => { const i = args.indexOf(n); if (i < 0) return null; if (!args[i + 1]) usage(); return args[i + 1]; };
function usage() { console.error('usage: code-pins.mjs [--check] [--code-only] [--out <artifacts folder>] [--forge-log <file>]'); process.exit(2); }
const check = flag('--check');
const codeOnly = flag('--code-only');
const here = new URL('.', import.meta.url).pathname;
const pool = `${here}../../contracts/poolv2`;
const out = valueOf('--out') ?? `${pool}/out`;
const forgeLog = valueOf('--forge-log');
const target = `${pool}/script/CodePins.sol`;
let stale = 0;

// ---- 1. the creation-code table
const rows = [];
for (const [constant, file, name] of PINNED) {
  const path = `${out}/${file}/${name}.json`;
  if (!existsSync(path)) { console.error(`code-pins: no artifact ${path}: run forge build in contracts/poolv2 first`); process.exit(2); }
  const object = JSON.parse(readFileSync(path, 'utf8')).bytecode?.object;
  // a creation code with a library placeholder (__$…$__) is not the bytes that land; none of these contracts links a library
  if (typeof object !== 'string' || !/^0x([0-9a-f]{2})+$/.test(object)) { console.error(`code-pins: ${path} holds no plain creation code (bytecode.object)`); process.exit(2); }
  const code = Buffer.from(object.slice(2), 'hex');
  rows.push({ constant, file, name, hash: keccak256(code), size: code.length });
}

const width = Math.max(...rows.map((r) => r.constant.length));
const text = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @notice keccak256 of the creation code (no constructor arguments: \`type(X).creationCode\`) of each contract the deploy scripts
///         build from this tree's sources and that no other pin holds. On Ethereum mainnet DeployPoolV2, DeployBridgeGateGen2
///         and AttachTxbtc refuse (\`held\`) a creation code whose hash is not the one here, so what lands is the build this
///         table was made from. test/ScriptCodePins.t.sol asserts the table against the build.
///
///         GENERATED by tools/pool-v2/code-pins.mjs from the build's artifacts: do not edit by hand. Made once, at the code
///         lock, from a clean build of the locked tree:
///           (cd contracts/poolv2 && forge build) && node tools/pool-v2/code-pins.mjs
///         A change to any of these contracts' sources, to the compiler or to its settings (foundry.toml) changes a hash: the
///         table is then made again and reviewed like any other pin.
library CodePins {
${rows.map((r) => `    /// src/${r.file}: ${r.name}, ${r.size} bytes of creation code\n    bytes32 internal constant ${r.constant} = ${r.hash};`).join('\n')}

    /// Reverts on Ethereum mainnet unless \`creationCode\` is the pinned build's; on every other chain it holds nothing (a test
    /// chain takes the checkout's build, as the tests do).
    function held(bytes memory creationCode, bytes32 pin, string memory name) internal view {
        require(
            block.chainid != 1 || keccak256(creationCode) == pin,
            string.concat("on mainnet the creation code of ", name, " must be the pinned build's (script/CodePins.sol)")
        );
    }
}
`;

if (check) {
  const have = existsSync(target) ? readFileSync(target, 'utf8') : '';
  if (have !== text) { console.error('code-pins: contracts/poolv2/script/CodePins.sol is not what this build gives'); stale++; }
  else console.log('code-pins: contracts/poolv2/script/CodePins.sol is this build\'s');
} else {
  writeFileSync(target, text);
  for (const r of rows) console.log(`${r.constant.padEnd(width)} ${r.hash}  ${String(r.size).padStart(6)} B  ${r.name}`);
  console.log('wrote contracts/poolv2/script/CodePins.sol');
}

// ---- 2. the two streams' pins, from a landing in forge's own EVM
if (!codeOnly) {
  // name, the file that declares it, its Solidity type: each is declared once, as `<type> internal constant <name> = 0x…;`
  const STREAM_PINS = [
    ['ZK_STREAM', 'DeployPoolV2.s.sol', 'address'],
    ['ZK_STREAM_CODEHASH', 'DeployPoolV2.s.sol', 'bytes32'],
    ['BATCH_STREAM_PIN', 'DeployBridgeGateGen2.s.sol', 'address'],
    ['BATCH_STREAM_CODEHASH_PIN', 'DeployBridgeGateGen2.s.sol', 'bytes32'],
    ['RELAY_ZIREN_KEY_PIN', 'DeployBridgeGateGen2.s.sol', 'bytes32'],
    ['MINT_ZIREN_KEY_PIN', 'DeployBridgeGateGen2.s.sol', 'bytes32'],
  ];
  let log;
  if (forgeLog) {
    log = readFileSync(forgeLog, 'utf8');
  } else {
    // no RPC from the environment either: the landing runs in forge's own EVM, where the CREATE2 factory stands
    const env = { ...process.env, FOUNDRY_DISABLE_NIGHTLY_WARNING: '1' };
    for (const k of ['ETH_RPC_URL', 'FOUNDRY_ETH_RPC_URL', 'FOUNDRY_FORK_URL', 'BRIDGE_GEN2_SALT', 'BRIDGE_GEN2_FIXTURE', 'POOL_V2_SALT_TAG']) delete env[k];
    const forge = (a) => {
      try { return execFileSync('forge', a, { cwd: pool, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 1 << 28 }); }
      catch (e) { console.error(`code-pins: forge ${a.join(' ')} failed${e.code === 'ENOENT' ? ' (forge is not on PATH)' : ''}:\n${(e.stdout ?? '') + (e.stderr ?? '')}`.slice(0, 4000)); process.exit(2); }
    };
    log = forge(['script', 'script/DeployPoolV2.s.sol', '--sig', 'zkPins()', '--offline'])
      + forge(['script', 'script/BridgeGen2Land.sol:BridgeGen2Land', '--offline']);
  }
  const sources = {};
  for (const [name, file, type] of STREAM_PINS) {
    const hex = type === 'address' ? 40 : 64;
    // the line forge prints for it: the name, blanks, the value (a longer name that starts with this one does not match)
    const found = [...log.matchAll(new RegExp(`^\\s*${name}\\s+(0x[0-9a-fA-F]{${hex}})\\s*$`, 'gm'))].map((m) => m[1]);
    if (found.length === 0 || new Set(found).size !== 1) { console.error(`code-pins: forge's output names ${name} ${found.length} times${found.length ? ', with different values' : ''}`); process.exit(2); }
    const path = `${pool}/script/${file}`;
    sources[path] ??= readFileSync(path, 'utf8');
    const decl = new RegExp(`(${type} internal constant ${name} = )(0x[0-9a-fA-F]{${hex}});`, 'g');
    const have = [...sources[path].matchAll(decl)];
    if (have.length !== 1) { console.error(`code-pins: script/${file} declares ${name} ${have.length} times (expected once, as "${type} internal constant ${name} = 0x…;")`); process.exit(2); }
    const same = have[0][2] === found[0];
    if (!same) {
      if (check) { console.error(`code-pins: ${name} in script/${file} is ${have[0][2]}, this build gives ${found[0]}`); stale++; }
      else sources[path] = sources[path].replace(decl, `$1${found[0]};`);
    }
    console.log(`${name.padEnd(26)} ${found[0]}  ${same ? 'unchanged' : check ? 'STALE' : 'rewritten'}  script/${file}`);
  }
  if (!check) for (const [path, src] of Object.entries(sources)) if (src !== readFileSync(path, 'utf8')) { writeFileSync(path, src); console.log(`wrote ${path.slice(pool.length + 1)}`); }
}
if (stale) process.exit(1);
