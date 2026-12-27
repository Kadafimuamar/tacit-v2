// Pool v2 behind DualMode on a fresh anvil, built from this checkout's sources with solc 0.8.39 and the pool's own forge settings
// (contracts/poolv2/foundry.toml: optimizer 200 runs, evm prague, no metadata hash or CBOR), no forge needed. The ceremony verifier's init
// code hash is checked against the pin (DeployPoolV2.CEREMONY_VERIFIER_INITCODE_HASH, FastRealKey.t.sol), so the build is forge's.
//
// The stack lands at the addresses of contracts/poolv2/test/fixtures/fast-real/t1.json (chain 31337, the pool at anvil account 0's fourth
// address), so the fixture's extHash holds: the pinned garnish v2 runtime (contracts/poolv2/smoke/garnish.bin, its code hash checked against
// DualMode.GARNISH_RUNTIME), the BLS leg (`bls: 'ceremony'`, the real TransactVerifier, or `'accept'`, a stand-in that accepts every BLS
// proof, for spends whose statement no sealed-key proof exists for), DualMode with its canary, and ShieldedPoolV2 with ETH. Slow mode's stream is a
// stand-in that settles every receipt (`AcceptStream`): what slow mode is tested for here is the client's branch and id against DualMode's
// own fold, not the zk shrink.
//
// Needs solc 0.8.39 (POOL_V2_SOLC, else forge's svm copy), solady at the pinned commit (POOL_V2_LIB: a directory holding solady/src,
// else contracts/poolv2/lib) and anvil (~/.foundry/bin/anvil).
import { spawn, execFileSync } from 'node:child_process';
import { existsSync, readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { homedir, tmpdir } from 'node:os';
import { ROOT } from './pool-v2-anvil.mjs';
import { makeRpc } from '../dapp/pool-v2/scan.js';
import { word, selector } from '../dapp/pool-v2/abi.js';
import { ASSET } from '../dapp/pool-v2/model.js';
import { keccak_256, bytesToHex, hexToBytes } from '../dapp/vendor/tacit-deps.min.js';

const P2 = join(ROOT, 'contracts/poolv2');
const svm = [join(homedir(), 'Library/Application Support/svm/0.8.39/solc-0.8.39'), join(homedir(), '.svm/0.8.39/solc-0.8.39')];
export const SOLC = process.env.POOL_V2_SOLC || svm.find((f) => existsSync(f)) || svm[0];
export const LIB = process.env.POOL_V2_LIB || join(P2, 'lib');
export const ANVIL = join(homedir(), '.foundry/bin/anvil');
export const GARNISH_BIN = join(P2, 'smoke/garnish.bin');
export const CEREMONY_INITCODE = '793fcb16831c83b0758d8fc251bb23d99d836c38b2c18ad509fd7e20dc3485aa';
export const UNIT = 10n ** 10n;
export const missing = () => [SOLC, join(LIB, 'solady/src/utils/SafeTransferLib.sol'), ANVIL, GARNISH_BIN].filter((f) => !existsSync(f));

// test-only stand-ins (compiled with the sources; never deployed outside this harness)
const MOCKS = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;
/// TEST ONLY: slow mode's stream entry settling every receipt.
contract AcceptStream { function verify(bytes calldata, bytes32) external pure returns (bool) { return true; } }
/// TEST ONLY: a BLS leg accepting every proof.
contract AcceptBLS { function verifyProof(bytes calldata, uint256[8] calldata) external pure returns (bool) { return true; } }
/// TEST ONLY: the execution gas of one call (its frame's, the copy of its calldata into this frame included: meter an account without
/// code with the same data and take the difference).
contract Meter {
    function run(address to, bytes calldata data) external returns (uint256 used, bool ok) {
        bytes memory d = data;
        uint256 g = gasleft();
        (ok,) = to.call(d);
        used = g - gasleft();
    }
}
`;

const hex = (b) => '0x' + bytesToHex(b);
const keccakHex = (h) => bytesToHex(keccak_256(hexToBytes(String(h).replace(/^0x/, ''))));

let built = null;
/** The contracts' init code (hex, no 0x) and DualMode's storage slots, compiled once per process. */
export function compile() {
  if (built) return built;
  const dir = mkdtempSync(join(tmpdir(), 'pool-v2-solc-'));
  try {
    const src = (f) => ({ urls: [f] });
    const input = {
      language: 'Solidity',
      sources: {
        'src/DualMode.sol': src('src/DualMode.sol'), 'src/ShieldedPoolV2.sol': src('src/ShieldedPoolV2.sol'),
        'src/TransactVerifier.sol': src('src/TransactVerifier.sol'), 'src/Poseidon2Hasher.sol': src('src/Poseidon2Hasher.sol'),
        'test/Mocks.sol': { content: MOCKS },
      },
      settings: {
        remappings: ['solady/=solady/src/'], optimizer: { enabled: true, runs: 200 }, evmVersion: 'prague',
        metadata: { bytecodeHash: 'none', appendCBOR: false },
        outputSelection: { '*': { '*': ['evm.bytecode.object', 'storageLayout'] } },
      },
    };
    const f = join(dir, 'in.json');
    writeFileSync(f, JSON.stringify(input));
    const out = JSON.parse(execFileSync(SOLC, ['--standard-json', '--base-path', P2, '--include-path', LIB, f], { maxBuffer: 1 << 28 }).toString());
    const errs = (out.errors || []).filter((e) => e.severity === 'error');
    if (errs.length) throw new Error(errs.map((e) => e.formattedMessage).join('\n'));
    const c = (file, name) => out.contracts[file][name];
    const code = {};
    for (const [file, name] of [['src/DualMode.sol', 'DualMode'], ['src/ShieldedPoolV2.sol', 'ShieldedPoolV2'], ['src/TransactVerifier.sol', 'TransactVerifier'],
      ['src/Poseidon2Hasher.sol', 'Poseidon2Hasher'], ['src/Poseidon2Parts.sol', 'Poseidon2H2'], ['src/Poseidon2Parts.sol', 'Poseidon2H3'],
      ['src/Poseidon2Parts.sol', 'Poseidon2Climb'], ['test/Mocks.sol', 'AcceptStream'], ['test/Mocks.sol', 'AcceptBLS'], ['test/Mocks.sol', 'Meter']]) code[name] = c(file, name).evm.bytecode.object;
    if (keccakHex(code.TransactVerifier) !== CEREMONY_INITCODE) throw new Error('the ceremony verifier built here is not the pinned init code: not forge\'s build');
    const slot = Object.fromEntries(c('src/DualMode.sol', 'DualMode').storageLayout.storage.map((s) => [s.label, BigInt(s.slot)]));
    built = { code, slot };
    return built;
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

/** keccak256(abi.encode(key, slot)): a mapping's entry. */
export const mapSlot = (key, slot) => '0x' + keccakHex(word(BigInt(key)) + word(slot));

/**
 * A fresh anvil with the stack. Returns { rpc, url, send, call, accounts, pool, dual, bls, garnish, stream, hasher, stop, snapshot, revert,
 * setFastOff }. `pool` must come out at `poolAt` (the fixture's address). `poolVerifier: 'bls'` gives the pool the BLS leg itself as its verifier
 * (a BLS-only pool, the layout the DEV previews have), for comparison.
 */
export async function startStack({ port, bls: blsKind = 'ceremony', hardfork = 'osaka', poolAt = null, poolVerifier = 'dual' } = {}) {
  const { code, slot } = compile();
  const anvil = spawn(ANVIL, ['--hardfork', hardfork, '--port', String(port), '--silent', '--gas-limit', '60000000'], { stdio: 'ignore' });
  const stop = () => { try { anvil.kill(); } catch {} };
  process.on('exit', stop);
  const url = `http://127.0.0.1:${port}`;
  const rpc = makeRpc(url, (u, i) => fetch(u, i));
  for (let i = 0; ; i++) {
    try { await rpc('eth_chainId'); break; } catch { if (i > 50) throw new Error('anvil did not start'); await new Promise((r) => setTimeout(r, 200)); }
  }
  const accounts = (await rpc('eth_accounts')).map((a) => a.toLowerCase());
  async function receipt(hash) {
    for (let i = 0; ; i++) {
      const r = await rpc('eth_getTransactionReceipt', [hash]);
      if (r) return r;
      if (i > 200) throw new Error(`no receipt for ${hash}`);
      await new Promise((ok) => setTimeout(ok, 25));
    }
  }
  /** Sends and waits; a revert throws unless `allowRevert`. `gas` defaults to anvil's estimate. */
  async function send(from, to, data, { value = 0n, gas = null, allowRevert = false } = {}) {
    const tx = { from, ...(to ? { to } : {}), data, value: '0x' + BigInt(value).toString(16), ...(gas != null ? { gas: '0x' + BigInt(gas).toString(16) } : {}) };
    const r = await receipt(await rpc('eth_sendTransaction', [tx]));
    if (r.status !== '0x1' && !allowRevert) throw new Error(`transaction ${r.transactionHash} reverted`);
    return r;
  }
  const call = (to, data, from = undefined) => rpc('eth_call', [{ to, data, ...(from ? { from } : {}) }, 'latest']);
  const deploy = async (name, args = '', from = accounts[1]) => (await send(from, null, '0x' + code[name] + args, { gas: 16_000_000 })).contractAddress.toLowerCase();

  const garnishRuntime = readFileSync(GARNISH_BIN);
  const garnish = '0x' + '6a'.repeat(20);
  await rpc('anvil_setCode', [garnish, hex(garnishRuntime)]);
  const h2 = await deploy('Poseidon2H2'), h3 = await deploy('Poseidon2H3'), climb = await deploy('Poseidon2Climb');
  const hasher = await deploy('Poseidon2Hasher', word(h2) + word(h3) + word(climb));
  const bls = await deploy(blsKind === 'ceremony' ? 'TransactVerifier' : 'AcceptBLS');
  const stream = await deploy('AcceptStream');
  const streamHash = keccakHex(await rpc('eth_getCode', [stream, 'latest']));
  // the canary DualMode keeps (the sealed key's smoke proof; the stand-in accepts it like anything else): the constructor runs it
  // through the BLS leg. Head: four words, the offset of the bytes, the eight public words in line; then the proof's length and bytes.
  const canary = JSON.parse(readFileSync(join(P2, 'smoke/transact-proof.json'), 'utf8'));
  const dual = await deploy('DualMode', word(bls) + word(garnish) + word(stream) + word('0x' + streamHash)
    + word(13 * 32) + canary.pub.map((x) => word(BigInt(x))).join('') + word(512) + canary.proof.slice(2));
  for (let n = Number(await rpc('eth_getTransactionCount', [accounts[0], 'latest'])); n < 3; n++) await send(accounts[0], accounts[0], '0x');
  const pool = await deploy('ShieldedPoolV2', word(poolVerifier === 'bls' ? bls : dual) + word(hasher) + word(96) + word(1) + [ASSET.ETH, 0n, UNIT].map(word).join(''), accounts[0]);
  if (poolAt && pool !== poolAt.toLowerCase()) throw new Error(`the pool landed at ${pool}, not ${poolAt}`);
  const meter = await deploy('Meter');
  /** Execution gas of `data` sent to `to` from the meter, less the same call to an account without code (the copy and the call's own cost). */
  async function exec(to, data) {
    const run = (t) => '0x' + selector('run(address,bytes)') + word(t) + word(64) + word((data.length - 2) / 2) + data.slice(2).padEnd(Math.ceil((data.length - 2) / 64) * 64, '0');
    const at = async (t) => {
      const r = await rpc('eth_call', [{ from: accounts[5], to: meter, data: run(t), gas: '0xe4e1c0' }, 'latest']);
      return { used: BigInt('0x' + r.slice(2, 66)), ok: BigInt('0x' + r.slice(66, 130)) === 1n };
    };
    const [a, b] = [await at(to), await at('0x' + '00'.repeat(19) + 'ee')];
    if (!a.ok) throw new Error('the metered call reverted');
    return a.used - b.used;
  }
  return {
    url, rpc, send, call, accounts, pool, dual, bls, garnish, stream, hasher, stop, slot, garnishRuntime, exec,
    snapshot: () => rpc('evm_snapshot'),
    revert: (id) => rpc('evm_revert', [id]),
    setFastOff: (on) => rpc('anvil_setStorageAt', [dual, '0x' + word(slot.fastOff), '0x' + word(on ? 1 : 0)]),
  };
}
