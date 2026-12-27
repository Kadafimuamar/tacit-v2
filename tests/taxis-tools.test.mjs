// The checks before a payment or a deposit in tools/taxis-signet.mjs and dapp/praxis/signet/gate.js, offline:
// the chain and the explorer are stand-ins.
//
//   node tests/taxis-tools.test.mjs
//
// The payment's OP_RETURN carries the pool's mint domain (`TaxisLocks.mintDomain()`). One known answer is pinned in the
// three languages: here, in taxis/tests/pay.rs and in taxis/sol/test/MintDomain.t.sol, which shows these exact scripts
// to the real contract (and its old and wrong ones, which it refuses). The constants below were computed with Python's
// `hashlib`; a test here reads the other two files and fails if they stopped carrying the same bytes.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { assertMine, assertDeposit, readMintDomain, sha256Hex, verifyShare, paymentOutputs } from '../tools/taxis-signet.mjs';
import { hexToBytes } from '../dapp/vendor/tacit-deps.min.js';
import { SELECTOR, MINT_TAG, claimPlan, sharedHeight, reverseHex, mintDomain, mintScript, mintOf } from '../dapp/praxis/signet/gate.js';

// chain id 1 and the reserver 0x0102..14
const RESERVER = '0x' + '0102030405060708090a0b0c0d0e0f1011121314';
const DOMAIN = 'd880913e2d3d0c5354e906016d3d51cd';
const DOMAIN_SEPOLIA = '0d9f1495812919115f1369a854d4cb3f';
const DOMAIN_ANVIL = '9abcc81b67036c6a63be5203899128cb';
// what a payment for chain id 2, for the reserver ending 0x15, or with a little-endian chain id carries
const DOMAIN_CHAIN_TWO = 'e9c8b75d624c030282b83a73f9f1f4a9';
const DOMAIN_OTHER_RESERVER = '342b186133debf0d4c78c866fa753c96';
const DOMAIN_LITTLE_ENDIAN = 'c84e02df68c77c31a408b5b29e52d9f4';
const ACCOUNT = '0x' + '00'.repeat(17) + '0a11ce';
const REFERENCE = '11'.repeat(32);
// 6a, a push of 42 (0x2a) or 74 (0x4a), TXMINT, the domain, the account (and the reference)
const SCRIPT = '6a2a54584d494e54d880913e2d3d0c5354e906016d3d51cd00000000000000000000000000000000000a11ce';
const SCRIPT_REF = '6a4a54584d494e54d880913e2d3d0c5354e906016d3d51cd00000000000000000000000000000000000a11ce1111111111111111111111111111111111111111111111111111111111111111';
// the scripts of before the domain (a push of 26 and of 58, the tag PXMINT), the old tag in the new layout, the new tag without a domain
const OLD_SCRIPT = '6a1a50584d494e5400000000000000000000000000000000000a11ce';
const OLD_SCRIPT_REF = '6a3a50584d494e5400000000000000000000000000000000000a11ce1111111111111111111111111111111111111111111111111111111111111111';
const OLD_TAG = '6a2a50584d494e54d880913e2d3d0c5354e906016d3d51cd00000000000000000000000000000000000a11ce';
const NO_DOMAIN = '6a1a54584d494e5400000000000000000000000000000000000a11ce';

const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const POOL = '0x' + '11'.repeat(20), GATE = '0x' + '22'.repeat(20), RELAY = '0x' + '33'.repeat(20);
const ME = '0x' + 'aa'.repeat(20), OTHER = '0x' + 'bb'.repeat(20), NONE = '0x' + '00'.repeat(20);
const KEY = 'cd'.repeat(32), TIP = 'ab'.repeat(31) + 'cd';
const lock = ({ holder = NONE, reserver = POOL, deposit = 0, redeem = 0 } = {}) => '0x' + word(holder) + word(0) + word(reserver) + word(deposit) + word(redeem);
// the domain of a locks contract on `chainId` that reserves for `reserver`, computed with node's own sha256
const nodeDomain = (chainId, reserver) => createHash('sha256')
  .update('tacit-taxis/mint').update(Buffer.from(BigInt(chainId).toString(16).padStart(16, '0'), 'hex')).update(Buffer.from(reserver.replace(/^0x/, ''), 'hex'))
  .digest('hex').slice(0, 32);
// a bytes16 comes back as the first half of a word
const bytes16 = (d) => '0x' + d.padEnd(64, '0');

// a node whose answers depend on the block tag
function node({ chainId = 11155111, final = lock(), latest = final, tip = TIP, size = 10000, minted = 0, redeemKey = 0, listClose = 2_000_000_000, domain = nodeDomain(chainId, POOL), domainAnswer = bytes16(domain) } = {}) {
  return async (_url, { body }) => {
    const { method, params } = JSON.parse(body);
    let result = '0x' + chainId.toString(16);
    if (method === 'eth_call') {
      const [{ data }, tag] = params, selector = data.slice(2, 10);
      result = {
        [SELECTOR.poolLocks]: '0x' + word(GATE), [SELECTOR.size]: '0x' + word(size), [SELECTOR.listClose]: '0x' + word(listClose),
        [SELECTOR.mintDomain]: domainAnswer,
        [SELECTOR.mintedOn]: '0x' + word(minted), [SELECTOR.seedOf]: '0x' + word(7), [SELECTOR.redeemKeyOf]: '0x' + word(redeemKey),
        [SELECTOR.locks]: tag === 'finalized' ? final : latest, [SELECTOR.relay]: '0x' + word(RELAY),
        [SELECTOR.tipHeight]: '0x' + word(100), [SELECTOR.tip]: '0x' + tip,
      }[selector];
    }
    return { json: async () => ({ result }) };
  };
}

let passed = 0;
const test = async (name, run) => { await run(); passed++; console.log('  ok  ', name); };

const signet = { hashAt: async (height) => (height === 100 ? reverseHex(TIP) : 'ee'.repeat(32)) };
const deposit = (over = {}, args = {}) => assertDeposit({ rpc: 'x', pool: POOL, account: ME, outputKey: KEY, sats: 10000, chain: signet, fetchImpl: node(over), now: 1_800_000_000, ...args });

await test('a listed lock nothing has been paid to is paid, naming the account, with the pool\'s domain', async () => {
  const { domain } = await deposit();
  assert.equal(domain, nodeDomain(11155111, POOL));
  assert.notEqual(domain, DOMAIN_SEPOLIA, 'the domain of another reserver on Sepolia is another domain');
});
await test('a deposit is refused when', async () => {
  await assert.rejects(deposit({ chainId: 1 }), /not Sepolia/);
  await assert.rejects(deposit({}, { sats: 9000 }), /exactly 10000 sats/);
  await assert.rejects(deposit({}, { sats: 12000 }), /exactly 10000 sats/);
  await assert.rejects(deposit({}, { account: NONE }), /account to mint to/);
  await assert.rejects(deposit({}, { account: 'nobody' }), /account to mint to/);
  await assert.rejects(deposit({ final: lock({ reserver: OTHER }), latest: lock({ reserver: OTHER }) }), /not listed/);
  await assert.rejects(deposit({ minted: 1 }), /minted for a payment already/);
  await assert.rejects(deposit({ redeemKey: 5 }), /redeemed/);
  await assert.rejects(deposit({ listClose: 1_700_000_000 }), /listClose/);
  await assert.rejects(deposit({ tip: 'ff'.repeat(32) }), /relay/);
  await assert.rejects(deposit({}, { chain: { hashAt: async () => { throw new Error('404'); } } }), /relay/);
});
await test('a deposit is refused when the locks contract does not carry the domain derived here', async () => {
  // another chain id, another reserver, the byte order of a little-endian chain id, the old payment's none, an answer that is no bytes16
  for (const domain of [DOMAIN_CHAIN_TWO, DOMAIN_OTHER_RESERVER, DOMAIN_LITTLE_ENDIAN, '00'.repeat(16), nodeDomain(11155111, OTHER)]) {
    await assert.rejects(deposit({ domain }), /mintDomain\(\)/, domain);
  }
  await assert.rejects(deposit({ domainAnswer: '0x' + nodeDomain(11155111, POOL) + '11'.repeat(16) }), /mintDomain\(\)/);
  await assert.rejects(deposit({ domainAnswer: '0x' + word(0) }), /mintDomain\(\)/);
});
await test('a pool of the old kind, with no listClose, is refused with a word about it', async () => {
  const withoutDates = async (url, init) => {
    const { method, params } = JSON.parse(init.body);
    if (method === 'eth_call' && params[0].data.slice(2, 10) === SELECTOR.listClose) return { json: async () => ({ error: { message: 'execution reverted' } }) };
    return node()(url, init);
  };
  await assert.rejects(deposit({}, { fetchImpl: withoutDates }), /no listClose/);
});

// the domain: the same answer in Rust (taxis/tests/pay.rs) and Solidity (taxis/sol/test/MintDomain.t.sol)
await test('the domain is the known answer, as sha256 of the prefix, the chain id (8 bytes, big-endian) and the reserver', () => {
  assert.equal(mintDomain(1, RESERVER, sha256Hex), DOMAIN);
  assert.equal(mintDomain(11155111, RESERVER, sha256Hex), DOMAIN_SEPOLIA);
  assert.equal(mintDomain(31337, RESERVER, sha256Hex), DOMAIN_ANVIL);
  // a hex or a decimal chain id is the same chain id, as is a reserver in capitals
  assert.equal(mintDomain('0x1', RESERVER.toUpperCase().replace('0X', '0x'), sha256Hex), DOMAIN);
  assert.equal(mintDomain('11155111', RESERVER, sha256Hex), DOMAIN_SEPOLIA);
  // each of the chain, the reserver and the byte order is part of it
  assert.equal(mintDomain(2, RESERVER, sha256Hex), DOMAIN_CHAIN_TWO);
  assert.equal(mintDomain(1, RESERVER.slice(0, -2) + '15', sha256Hex), DOMAIN_OTHER_RESERVER);
  assert.notEqual(mintDomain(1, RESERVER, sha256Hex), DOMAIN_LITTLE_ENDIAN);
  assert.equal(new Set([DOMAIN, DOMAIN_SEPOLIA, DOMAIN_ANVIL, DOMAIN_CHAIN_TWO, DOMAIN_OTHER_RESERVER, DOMAIN_LITTLE_ENDIAN]).size, 6);
  // node's sha256 agrees with the vendored one, so the check above does not rest on one implementation
  for (const [id, r] of [[1, RESERVER], [11155111, POOL], [31337, GATE], [2n ** 64n - 1n, ME]]) assert.equal(mintDomain(id, r, sha256Hex), nodeDomain(id, r));
  // no chain id of 0 or past 8 bytes, no reserver that is not 20 bytes, no hash that is not 32
  assert.throws(() => mintDomain(0, RESERVER, sha256Hex), /chain id/);
  assert.throws(() => mintDomain(2n ** 64n, RESERVER, sha256Hex), /chain id/);
  assert.throws(() => mintDomain(1, '0x1234', sha256Hex), /20 bytes/);
  assert.throws(() => mintDomain(1, RESERVER, () => 'ab'), /32 bytes/);
});
await test('readMintDomain returns the derived domain when the contract answers it, and refuses any other answer', async () => {
  const answering = (a) => async () => a;
  assert.equal(await readMintDomain(answering(bytes16(DOMAIN)), { chainId: 1, locks: GATE, reserver: RESERVER }), DOMAIN);
  for (const bad of [bytes16(DOMAIN_CHAIN_TWO), bytes16(DOMAIN_OTHER_RESERVER), '0x', '0x' + DOMAIN, '0x' + '00'.repeat(32), '0x' + DOMAIN + '00'.repeat(15) + '01']) {
    await assert.rejects(readMintDomain(answering(bad), { chainId: 1, locks: GATE, reserver: RESERVER }), /mintDomain\(\)/, bad);
  }
});

await test('the mint script is the one the pool reads: the known answer', () => {
  assert.equal(MINT_TAG, '54584d494e54');
  assert.equal(Buffer.from(MINT_TAG, 'hex').toString(), 'TXMINT');
  assert.equal(mintScript(DOMAIN, ACCOUNT), SCRIPT);
  assert.equal(mintScript(DOMAIN, ACCOUNT, REFERENCE), SCRIPT_REF);
  assert.equal(SCRIPT.length / 2, 44);
  assert.equal(SCRIPT_REF.length / 2, 76);
  assert.equal(mintScript('0x' + DOMAIN.toUpperCase(), ACCOUNT.toUpperCase().replace('0X', '0x')), SCRIPT);
  assert.throws(() => mintScript(DOMAIN, '0x' + '00'.repeat(20)), /not zero/);
  assert.throws(() => mintScript(DOMAIN, '0x1234'), /20 bytes/);
  assert.throws(() => mintScript(DOMAIN, ACCOUNT, '11'), /32 bytes/);
  // no domain, a domain of the wrong size, and the call as it was before the domain (the account first) are all refused
  assert.throws(() => mintScript(undefined, ACCOUNT), /16 bytes/);
  assert.throws(() => mintScript(DOMAIN.slice(2), ACCOUNT), /16 bytes/);
  assert.throws(() => mintScript(DOMAIN + '00', ACCOUNT), /16 bytes/);
  assert.throws(() => mintScript(ACCOUNT), /16 bytes/);
  assert.throws(() => mintScript(ACCOUNT, REFERENCE), /16 bytes/);
});
const vout = (...scripts) => scripts.map((scriptpubkey) => ({ scriptpubkey, value: 0 }));
await test('mintOf reads the script the way the pool does, and nothing the pool would refuse', () => {
  assert.deepEqual(mintOf(vout(SCRIPT), DOMAIN), { to: ACCOUNT, reference: '' });
  assert.deepEqual(mintOf(vout('5120' + KEY, SCRIPT_REF, '0014' + '99'.repeat(20)), DOMAIN), { to: ACCOUNT, reference: REFERENCE });
  assert.deepEqual(mintOf(vout(SCRIPT.toUpperCase()), '0x' + DOMAIN), { to: ACCOUNT, reference: '' });
  // the old scripts (no domain, a push of 26 or 58, the old tag), the old tag in the new layout, the new tag with no domain
  for (const old of [OLD_SCRIPT, OLD_SCRIPT_REF, OLD_TAG, NO_DOMAIN]) assert.equal(mintOf(vout(old), DOMAIN), null, old);
  // a payment made for another chain id, another reserver, or with a little-endian chain id
  for (const wrong of [DOMAIN_CHAIN_TWO, DOMAIN_OTHER_RESERVER, DOMAIN_LITTLE_ENDIAN, DOMAIN_SEPOLIA, '00'.repeat(16)]) {
    assert.equal(mintOf(vout(mintScript(wrong, ACCOUNT)), DOMAIN), null, wrong);
    assert.deepEqual(mintOf(vout(mintScript(wrong, ACCOUNT)), wrong), { to: ACCOUNT, reference: '' });
  }
  // two mint scripts are not one, whatever their domains: the pool counts every script that has the shape
  assert.equal(mintOf(vout(SCRIPT, SCRIPT), DOMAIN), null);
  assert.equal(mintOf(vout(SCRIPT, SCRIPT_REF), DOMAIN), null);
  assert.equal(mintOf(vout(SCRIPT, mintScript(DOMAIN_CHAIN_TWO, ACCOUNT)), DOMAIN), null);
  // a zero account, a script of another length, a wrong push byte, another tag
  assert.equal(mintOf(vout('6a2a54584d494e54' + DOMAIN + '00'.repeat(20)), DOMAIN), null);
  assert.equal(mintOf(vout(SCRIPT + '00'), DOMAIN), null);
  assert.equal(mintOf(vout(SCRIPT.slice(0, 2) + '29' + SCRIPT.slice(4)), DOMAIN), null);
  assert.equal(mintOf(vout(SCRIPT.slice(0, 4) + '50584d494e54' + SCRIPT.slice(16)), DOMAIN), null);
  assert.equal(mintOf(vout(SCRIPT.slice(0, 4) + '54584d494e55' + SCRIPT.slice(16)), DOMAIN), null);
  assert.equal(mintOf([], DOMAIN), null);
  // reading needs the domain: none, and one of the wrong size, are errors and not a read of anything
  assert.throws(() => mintOf(vout(SCRIPT)), /16 bytes/);
  assert.throws(() => mintOf(vout(SCRIPT), ACCOUNT), /16 bytes/);
});
await test('a payment names its account in one OP_RETURN, and mintOf reads what the pool reads', () => {
  const hex = (b) => Buffer.from(b).toString('hex');
  const lockScript = hexToBytes('5120' + KEY), homeScript = hexToBytes('0014' + '99'.repeat(20)), memo = hexToBytes(mintScript(DOMAIN, ACCOUNT, '22'.repeat(32)));
  const outs = paymentOutputs({ lockScript, sats: 10000, memo, change: 500, homeScript });
  assert.deepEqual(outs.map((o) => o.value), [10000, 0, 500]);
  const paid = outs.map((o) => ({ scriptpubkey: hex(o.script), value: o.value }));
  assert.deepEqual(mintOf(paid, DOMAIN), { to: ACCOUNT, reference: '22'.repeat(32) });
  // the same payment is nothing to a pool of another chain or reserver
  assert.equal(mintOf(paid, DOMAIN_CHAIN_TWO), null);
  assert.equal(mintOf(paid, DOMAIN_OTHER_RESERVER), null);
  // a payment of another kind (a wallet's own) names nobody; two names are not one; a zero account is not one
  assert.equal(mintOf(paymentOutputs({ lockScript, sats: 1, change: 1, homeScript }).map((o) => ({ scriptpubkey: hex(o.script) })), DOMAIN), null);
  assert.equal(mintOf([...paid, paid[1]], DOMAIN), null);
  assert.equal(mintOf([{ scriptpubkey: '6a2a54584d494e54' + DOMAIN + '00'.repeat(20) }], DOMAIN), null);
  assert.equal(mintOf([{ scriptpubkey: '6a2a54584d494e55' + DOMAIN + '11'.repeat(20) }], DOMAIN), null);
});
await test('the Rust and the Solidity tests pin the same known answer', () => {
  const rust = readFileSync(new URL('../taxis/tests/pay.rs', import.meta.url), 'utf8');
  const sol = readFileSync(new URL('../taxis/sol/test/MintDomain.t.sol', import.meta.url), 'utf8');
  for (const [name, text] of [['taxis/tests/pay.rs', rust], ['taxis/sol/test/MintDomain.t.sol', sol]]) {
    for (const v of [DOMAIN, DOMAIN_SEPOLIA, DOMAIN_CHAIN_TWO, DOMAIN_OTHER_RESERVER, SCRIPT, SCRIPT_REF, OLD_SCRIPT, OLD_SCRIPT_REF, OLD_TAG, NO_DOMAIN]) {
      assert.ok(text.includes(v), `${name} does not carry ${v}`);
    }
    assert.ok(text.includes('0102030405060708090a0b0c0d0e0f1011121314') || text.includes('[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]'), `${name}: the reserver`);
  }
  assert.ok(rust.includes(DOMAIN_ANVIL) && rust.includes(DOMAIN_LITTLE_ENDIAN), 'the Rust test carries the other chains');
});

const mine = (over) => assertMine({ rpc: 'x', gate: GATE, account: ME, outputKey: KEY, fetchImpl: node(over) });
const reserved = lock({ reserver: ME });
await test('a final reservation is paid', () => mine({ final: reserved }));
await test('a single lock is not paid when', async () => {
  await assert.rejects(mine({ final: lock({ reserver: OTHER }), latest: reserved }), /not final/);
  await assert.rejects(mine({ final: reserved, latest: lock({ reserver: ME, deposit: 1, redeem: 2 }) }), /burned/);
  await assert.rejects(mine({ final: reserved, latest: lock({ reserver: ME, deposit: 1, holder: OTHER }) }), /another account/);
});

// the relay holds the real blocks up to 100, and the explorer's chain goes on past it
const chainOf = (tip) => ({
  tipHeight: async () => tip,
  hashAt: async (height) => height.toString(16).padStart(64, '0'),
  headers: async (from, to) => '00'.repeat(80 * Math.max(0, to - from + 1)),
});
const relayAt = (real, tip) => ({ tipHeight: async () => tip, knows: async (hash) => Number(BigInt('0x' + reverseHex(hash))) <= real });

await test('a relay well ahead of the shared block is searched back to it', async () => {
  assert.equal(await sharedHeight({ chain: chainOf(400), relay: relayAt(100, 400), from: 400 }), 100);
});

await test('the payment proven is the largest output to the lock', async () => {
  const script = '5120' + KEY;
  const chain = {
    ...chainOf(101),
    tx: async () => ({ status: { confirmed: true, block_height: 100 }, vout: [{ scriptpubkey: script, value: 600 }, { scriptpubkey: '00', value: 90000 }, { scriptpubkey: script, value: 10000 }] }),
    coinbaseTxid: async () => 'cb',
  merkleProof: async () => ({ block_height: 100, merkle: [], pos: 0 }),
    rawTx: async () => '02000000' + '00'.repeat(60),
  };
  const plan = await claimPlan({ chain, relay: relayAt(101, 101), txid: 'x', outputKey: KEY });
  assert.equal(plan.claim.vout, 2);
});

// the share `taxis/tests/pool_header.rs` (a_share_made_here_for_the_pool) makes, which the pool's
// test_a_share_made_in_rust takes: its proof is the maker's, address(0xa0), over this header
await test('a share verifies for its maker and for nobody else', async () => {
  const header = hexToBytes('54584c4f434b303164000000000000008000000000000000080000000000000008000000000000000300000000000000010000000000000001000000000000004000000000000000400000000000000074c59be22ab30bdd03fb63a11013185138bb17b3464540ef8b82c02f84658cc0e5d4c3f2e1a3b1d0c2d0c7e3f2a3d6161e4b1cbab3a1d0a20ece46cd8b5daa00d0b695454cd8f140b76b663e85027317b8b773670044c0435902b935854b481a00000000000000000000000000000000000000000000000000000000000000005253f257d0403257286d46defa5bc098b01408cd500ec06c4d9798e90e852f000ee2383c058715cbf781b3841a62270100000000000000000000000000000000');
  const point = hexToBytes('026db3acb18b64f526fea70dd09fa1615f19e56a6591d0eef627543863aa99276d');
  const proof = hexToBytes('f67bfde90e31e25bd342df08bf2ec56ea472db8ed181f452fe25aa58e2652e8c957a5f26d24b8f7269103b2ecdb8048e5e5b0bae3493388620f6f1c0baba628d');
  const maker = hexToBytes('00'.repeat(19) + 'a0'), other = hexToBytes('00'.repeat(19) + 'a1');
  assert.equal(verifyShare(header, { point, proof, maker }), true);
  assert.equal(verifyShare(header, { point, proof, maker: other }), false);
  // a share with no maker (the two-line file of the first proof) is refused, not checked against nothing
  assert.throws(() => verifyShare(header, { point, proof }), /maker/);
});

console.log(`\n${passed} passed`);
