// The production pool v2 relayer in a process of its own, for tests/wallet-fork/exits-fork.mjs: the API (worker/src/index.js on the Node
// harness, with an in-memory store) and the sender (fulfiller/pool-v2-relay.mjs, the hosted watchtower's loop), as tests/pool-v2-anvil.mjs
// starts them. Its own process because the wallet's sealed-key proof holds a thread for minutes: a sender on that thread could not renew
// its terms, and the API calls a relayer whose terms are two minutes old not ready. In production they are apart from the wallet too.
//
//   node tests/wallet-fork/relayer.mjs <rpc url> <pool> <bridge gate> <txBTC adapter>
// Funds a new sender key on the node (anvil_setBalance), then prints one line of JSON: { api, relayer, txbtcWei }. The sender's log goes to
// stderr. It takes fees in ETH and in txBTC; a txBTC unit (a satoshi) is priced at TXBTC_WEI, a rate set here for the test (1 BTC = 30 ETH).
import { ASSET } from '../../dapp/pool-v2/model.js';
import { secp, keccak_256, bytesToHex } from '../../dapp/vendor/tacit-deps.min.js';

const [url, pool, gate, adapter] = process.argv.slice(2);
const TXBTC_WEI = 3n * 10n ** 11n;
if (!url || !pool || !gate || !adapter) { console.error('usage: relayer.mjs <rpc url> <pool> <bridge gate> <txBTC adapter>'); process.exit(2); }
const { createMemDriver } = await import('../../server/driver-mem.mjs');
const { createCacheStorage } = await import('../../server/cache-mem.mjs');
globalThis.caches ??= createCacheStorage({ maxBytes: 8 * 1024 * 1024 });
const { buildEnv, createCtxFactory, createTacitServer } = await import('../../server/harness.mjs');
const workerModule = (await import('../../worker/src/index.js')).default;
const { makePoolV2Relay, makeEthRpc } = await import('../../fulfiller/pool-v2-relay.mjs');

const rpc = async (method, params) => {
  const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  const j = await r.json();
  if (j.error) throw new Error(`${method}: ${j.error.message}`);
  return j.result;
};
const chainId = String(BigInt(await rpc('eth_chainId', [])));
const driver = createMemDriver();
const env = buildEnv(driver, { extra: { POOL_V2_RELAY_ENABLED: 'true', POOL_V2_RELAY_RPCS: JSON.stringify({ [chainId]: url }) } });
const server = createTacitServer({ workerModule, env, driver, ctxFactory: createCtxFactory() });
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const priv = bytesToHex(secp.utils.randomPrivateKey());
const sender = makePoolV2Relay({
  kv: env.REGISTRY_KV, chainId, contracts: { pool, gate, adapter }, assets: { [ASSET.ETH]: { weiPerUnit: String(10n ** 10n) }, [ASSET.TXBTC]: { weiPerUnit: String(TXBTC_WEI) } },
  priv, rpc: makeEthRpc([url]), secp, keccak256: keccak_256, log: (m) => console.error(`  ${m}`),
});
await rpc('anvil_setBalance', [sender.address, '0x' + (10n ** 19n).toString(16)]);
let running = null;
const tick = () => (running ||= sender.tick().finally(() => { running = null; }));
setInterval(() => { tick().catch((e) => console.error(`  relay tick: ${e.message}`)); }, 300);
await tick();
console.log(JSON.stringify({ api: `http://127.0.0.1:${server.address().port}`, relayer: sender.address.toLowerCase(), txbtcWei: String(TXBTC_WEI) }));
