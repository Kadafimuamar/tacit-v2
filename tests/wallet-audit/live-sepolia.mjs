// The one pinned deployment (deployments.js: the Sepolia preview), read from its own pinned node with the wallet's own code. Not part of
// the offline tests: it asks the public node named in the entry (read-only, nothing of a wallet in any request) and prints what it finds;
// it exits 0 whatever the answer, and says for each point whether what the review found on 2026-12-25 is still so.
//   node tests/wallet-audit/live-sepolia.mjs
import { SEL } from '../../dapp/pool-v2/abi.js';
import { ASSET } from '../../dapp/pool-v2/model.js';
import { deploymentConfig } from '../../dapp/pool-v2/deployments.js';
import { Scanner, makeRpc } from '../../dapp/pool-v2/scan.js';
import { poolKeys } from '../../dapp/pool-v2/keys.js';

const cfg = deploymentConfig();
const rpc = makeRpc(cfg.rpc, (u, i) => fetch(u, i));
const w32 = (x) => BigInt(x).toString(16).padStart(64, '0');
const say = (still, what) => console.log(`${still ? 'STILL SO  ' : 'NOT NOW   '} ${what}`);

// 1. a new device (or a browser whose site data was cleared) scans from the deploy block: does the pinned node serve the pool's history?
const head = BigInt(await rpc('eth_blockNumber'));
let failed = 0, why = '';
for (let run = 0; run < 3; run++) {
  const sc = new Scanner(poolKeys(new Uint8Array(32).fill(1), { chainId: BigInt(cfg.chainId), pool: cfg.pool }, { unboundRho: cfg.memoRho === 'unbound' }), { fromBlock: BigInt(cfg.deployBlock) });
  try { await sc.sync(rpc, cfg.pool); } catch (e) { failed++; why = String(e.message).slice(0, 80); }
}
say(failed > 0, `a scan from the deploy block (${head - BigInt(cfg.deployBlock)} blocks back) fails on the pinned node: ${failed} of 3 runs${why ? ` ("${why}")` : ''}`);

// 2. the asset ids the wallet shields and spends under, against the ids the deployed pool lists
const unit = async (asset) => { try { return BigInt(await rpc('eth_call', [{ to: cfg.pool, data: '0x' + SEL.unitOf + w32(asset) }, 'latest'])); } catch (e) { return `reverts (${e.rpc?.data ?? e.message})`; } };
const eth = await unit(ASSET.ETH), one = await unit(1n), btc = await unit(ASSET.TXBTC);
console.log(`           unitOf(the wallet's ETH id) = ${eth}; unitOf(1) = ${one}; unitOf(txBTC) = ${btc}`);
say(typeof eth === 'string', 'the deployed pool does not list the wallet\'s ETH asset id (0xc97d95cf is UnknownAsset): a shield from the card reverts');
say(one === 10n ** 10n, 'the deployed pool lists ETH as asset 1 (the id before 2026-12-14)');
say(btc === 10n ** 10n, 'the deployed pool\'s txBTC unit is 1e10 base units, not the reviewed side\'s TXBTC_UNIT (1)');
console.log(`           leaves in the pool: ${BigInt(await rpc('eth_call', [{ to: cfg.pool, data: '0x' + SEL.nextIndex }, 'latest']))}`);
