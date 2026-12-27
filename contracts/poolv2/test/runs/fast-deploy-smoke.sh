#!/usr/bin/env bash
# Fast mode through the real deploy path, on a local anvil: script/DeployPoolV2.s.sol lands the whole suite with the production
# ceremony verifier, two real fast statements are proven for THE POOL IT LANDED (sealed phase-2 key + garnish v2 prover), and
# FastDeploySmoke.s.sol shields, tries every refusal, spends for real, and checks replay and the fastOff switch.
#
#   KEYS=<dir with transact_final.zkey transact_vk.json transact.wasm seal.json> contracts/poolv2/test/runs/fast-deploy-smoke.sh
#
# KEYS: the four files of the key manifest (https://ipfs.filebase.io/ipfs/QmZZxdAGepHg62WGdehMowBpBibEsWE1dTgGufc7AXcmHA); the fixture tool
#   checks each one's sha256 against the seal's. See test/fixtures/fast-real/README.md for their CIDs.
# Needs: foundry (anvil, forge, cast), node 20+ with `npm ci` done at the repo root (snarkjs), and network access for CreateX's code
#   (CREATEX_RPC, default a public mainnet RPC: anvil has the CREATE2 factory built in but not CreateX, which the deploy lands the suite through).
# Env: PORT (18547), THREADS (8, the garnish prover's workers), HARDFORK (osaka), KEEP=1 (leave anvil running),
#   BLOCK_GAS_LIMIT (anvil's block gas limit, default 16,777,216 = EIP-7825's per-transaction cap: this anvil does not enforce 7825
#   itself, but it refuses a transaction whose gas limit is above the block gas limit, so the default makes it refuse what a node on
#   a post-Fusaka mainnet would),
#   GAS_MULT (default 105) and DEPLOY_ARGS (default --skip-simulation): forge's flags for the deploy. forge's own defaults (a 130 %
#   multiplier on its simulated gas) give the zk stack's largest deploy transaction (S2 ZkZerocheckStage: 15,336,667 gas used in the
#   run notes/fast-deploy-smoke.md records, 15,375,297 on the pinned stack) a limit of 22,429,875 in that run, over the cap, and the
#   deploy stops at it. Set both empty to see that: `GAS_MULT= DEPLOY_ARGS= DEPLOY_ONLY=1 ...`.
#   See notes/fast-deploy-smoke.md for the sweep (measured: with forge's simulation on only 97 works, 96 runs out of gas and 98, 100 are
#   over the cap at S2; with it skipped 100 and 105 work, 110 and 130 are over the cap at S2),
#   DEPLOY_ONLY=1 (stop after the deploy and its gas table: a quick way to try a flag set).
set -euo pipefail
cd "$(dirname "$0")/../.."                      # contracts/poolv2
ROOT="$(cd ../.. && pwd)"
PATH="$HOME/.foundry/bin:$PATH"
: "${KEYS:?KEYS=<dir with the sealed key files>}"
KEYS="$(cd "$KEYS" && pwd)"
PORT="${PORT:-18547}"
THREADS="${THREADS:-8}"
HARDFORK="${HARDFORK:-osaka}"
BLOCK_GAS_LIMIT="${BLOCK_GAS_LIMIT:-16777216}"
GAS_MULT="${GAS_MULT-105}"                       # unset -> 105; set but empty -> forge default (130)
DEPLOY_ARGS="${DEPLOY_ARGS---skip-simulation}"
CREATEX_RPC="${CREATEX_RPC:-https://ethereum-rpc.publicnode.com}"
RPC="http://127.0.0.1:$PORT"
# anvil's well-known dev account 0 (a public test key): the deployer
KEY0=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
DEPLOYER=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
CREATEX=0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed
FACTORY=0x4e59b44847b379578588920cA78FbF26c0B4956C
FIX=test/fixtures/fast-deploy-smoke
mkdir -p "$FIX"
export POOL_V2_DEPLOYER="$DEPLOYER" POOL_V2_NO_TAXIS=true

# The gas table: every transaction's gas used, the deploy's gas limits against EIP-7825's cap, and the spend's signed size.
receipts() {
node - "$PWD/broadcast/DeployPoolV2.s.sol/31337" "$PWD/broadcast/FastDeploySmoke.s.sol/31337" "$RPC" "${1:-}" "$PWD/$FIX/spend.log" <<'JS'
const fs = require('fs'), cp = require('child_process');
const [depDir, smokeDir, rpc, only, spendLog] = process.argv.slice(2);
const load = (f) => JSON.parse(fs.readFileSync(f, 'utf8'));
const show = (f, label) => {
  const j = load(f);
  const rc = Object.fromEntries(j.receipts.map((r) => [r.transactionHash, r]));
  let total = 0n;
  for (const t of j.transactions) {
    const r = rc[t.hash];
    const g = BigInt(r.gasUsed);
    total += g;
    console.log(`${String(g).padStart(10)}  status ${r.status}  ${t.contractName ?? t.function ?? t.transactionType}  ${t.function ?? ''}`.trimEnd());
  }
  console.log(`${String(total).padStart(10)}  total gas, ${j.transactions.length} transactions (${label})`);
  return j;
};
console.log('-- deploy');
const dep = show(`${depDir}/run-latest.json`, 'DeployPoolV2');
// EIP-7825 (Osaka mainnet): no transaction may carry a gas limit above 16,777,216. The limits are read back from the chain (what was
// actually sent, whether forge simulated the deploy or not).
const CAP = 16777216n;
const rc = Object.fromEntries(dep.receipts.map((r) => [r.transactionHash, r]));
const rows = dep.transactions.map((t) => ({
  limit: BigInt(cp.execFileSync('cast', ['tx', t.hash, 'gas', '--rpc-url', rpc]).toString().trim()),
  used: BigInt(rc[t.hash].gasUsed),
}));
const over = rows.filter((r) => r.limit > CAP);
const maxLimit = rows.reduce((m, r) => (r.limit > m ? r.limit : m), 0n);
const minHeadroom = rows.reduce((m, r) => Math.min(m, Number(r.limit) / Number(r.used)), 9);
console.log(`deploy transaction gas limits: largest ${maxLimit}, ${over.length} over the EIP-7825 cap (${CAP}); smallest limit / gas used ${minHeadroom.toFixed(3)}`);
if (over.length) { console.log('FAIL  a deploy transaction would be rejected by a node that enforces EIP-7825 (set GAS_MULT lower, see notes/fast-deploy-smoke.md)'); process.exitCode = 1; }
for (const n of only === 'deploy' ? [] : ['shield', 'spend']) {
  const f = fs.readdirSync(smokeDir).find((x) => x.startsWith(n) && x.endsWith('-latest.json'));
  if (!f) { console.log(`no ${n} broadcast file`); continue; }
  console.log(`-- ${n}`);
  const j = show(`${smokeDir}/${f}`, n);
  if (n === 'spend') {
    const h = j.transactions[0].hash;
    const raw = cp.execFileSync('cast', ['tx', h, '--raw', '--rpc-url', rpc]).toString().trim();
    const bytes = (raw.length - 2) / 2;
    console.log(`signed transaction ${bytes} bytes (geth txpool limit 131072): ${bytes < 131072 ? 'under' : 'OVER'}`);
    const r = load(`${smokeDir}/${f}`).receipts[0];
    console.log(`T1 gasUsed ${BigInt(r.gasUsed)}`);
    const m = fs.readFileSync(spendLog, 'utf8').match(/EIP-7623 floor gas (\d+)/);
    if (m) console.log(`calldata floor ${m[1]}: gas used ${BigInt(m[1]) === BigInt(r.gasUsed) ? 'equals' : 'DIFFERS from'} it`);
  }
}
JS
}

echo "== build"
forge build >"$FIX/build.log" 2>&1 || { tail -40 "$FIX/build.log"; exit 1; }
echo "forge $(forge --version | head -1)"

echo "== anvil --hardfork $HARDFORK --gas-limit $BLOCK_GAS_LIMIT (chain 31337)"
anvil --hardfork "$HARDFORK" --port "$PORT" --gas-limit "$BLOCK_GAS_LIMIT" --silent &
ANVIL=$!
[ "${KEEP:-0}" = 1 ] || trap 'kill $ANVIL 2>/dev/null || true' EXIT
for _ in $(seq 1 100); do cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.2; done
echo "chain id $(cast chain-id --rpc-url "$RPC")"

echo "== CreateX and the CREATE2 factory"
CODE="$(cast code "$CREATEX" --rpc-url "$CREATEX_RPC")"
[ "${#CODE}" -gt 100 ] || { echo "CreateX code not fetched from $CREATEX_RPC"; exit 1; }
cast rpc anvil_setCode "$CREATEX" "$CODE" --rpc-url "$RPC" >/dev/null
echo "CreateX at $CREATEX: $(cast code "$CREATEX" --rpc-url "$RPC" | wc -c) hex chars, codehash $(cast keccak "$(cast code "$CREATEX" --rpc-url "$RPC")")"
if [ "$(cast code "$FACTORY" --rpc-url "$RPC")" = "0x" ]; then
  cast rpc anvil_setCode "$FACTORY" "$(cast code "$FACTORY" --rpc-url "$CREATEX_RPC")" --rpc-url "$RPC" >/dev/null
  echo "CREATE2 factory set from $CREATEX_RPC"
else
  echo "CREATE2 factory $FACTORY: built into anvil"
fi

echo "== script/DeployPoolV2.s.sol (production ceremony verifier, no txBTC)${GAS_MULT:+, --gas-estimate-multiplier $GAS_MULT}${DEPLOY_ARGS:+ $DEPLOY_ARGS}"
set +e
forge script script/DeployPoolV2.s.sol --rpc-url "$RPC" --private-key "$KEY0" --broadcast --slow \
  ${GAS_MULT:+--gas-estimate-multiplier "$GAS_MULT"} ${DEPLOY_ARGS:-} 2>&1 | tee "$FIX/deploy.log" | grep -E "tx gas|chain|deployer|hasher|zk shrink|BLS12|garnish|verifier|pool|escrow|swapRouter|boxes|sp1Verifier|asset|deployBlock|already landed|Error|error|revert" | cut -c1-200
DEPLOY_RC="${PIPESTATUS[0]}"
set -e
if [ "$DEPLOY_RC" != 0 ]; then
  echo "FAIL  the deploy script exited $DEPLOY_RC after $(cast block-number --rpc-url "$RPC") blocks; the last lines of its output:"
  tail -12 "$FIX/deploy.log" | cut -c1-240
  exit "$DEPLOY_RC"
fi

if [ "${DEPLOY_ONLY:-0}" = 1 ]; then
  echo "== receipts (deploy only)"
  RC=0; receipts deploy || RC=$?
  echo "== done (DEPLOY_ONLY, exit $RC)"
  exit "$RC"
fi

echo "== where it landed"
forge script test/runs/FastDeploySmoke.s.sol --sig 'addresses()' --rpc-url "$RPC" 2>&1 | grep "ADDR " | tee "$FIX/addresses.txt"
POOL="$(sed -n 's/^ *ADDR pool *//p' "$FIX/addresses.txt" | tr -d ' ')"
[ -n "$POOL" ] || { echo "no pool address"; exit 1; }
[ "$(cast code "$POOL" --rpc-url "$RPC")" != "0x" ] || { echo "no code at the pool address $POOL"; exit 1; }

echo "== two real fast statements for pool $POOL on chain 31337 (sealed key, garnish prover, $THREADS threads)"
( cd "$ROOT" && POOL_ADDR="$POOL" CHAIN_ID=31337 OUT="$ROOT/contracts/poolv2/$FIX/a.json" node tools/pool-v2/make-fast-real-fixture.mjs "$KEYS" "$THREADS" )
( cd "$ROOT" && POOL_ADDR="$POOL" CHAIN_ID=31337 VARIANT=b OUT="$ROOT/contracts/poolv2/$FIX/b.json" node tools/pool-v2/make-fast-real-fixture.mjs "$KEYS" "$THREADS" )

run() { forge script test/runs/FastDeploySmoke.s.sol --rpc-url "$RPC" "$@" 2>&1; }
echo "== shield"
run --sig 'shield(string)' "$FIX/a.json" --private-key "$KEY0" --broadcast --slow | grep -E "^ *shield:|Error|revert|FAIL" || true
echo "== refusals (read-only)"
run --sig 'refusals(string,string)' "$FIX/a.json" "$FIX/b.json" | tee "$FIX/refusals.log" | grep -E "^(---|PASS|FAIL|INFO|  |refusals:)|Error|revert" || true
echo "== the real spend"
run --sig 'spend(string)' "$FIX/a.json" --private-key "$KEY0" --broadcast --slow | tee "$FIX/spend.log" | grep -E "^ *(PASS|FAIL|spend:)|Error|revert" || true
echo "== after the spend (read-only)"
run --sig 'afterSpend(string)' "$FIX/a.json" | tee "$FIX/after.log" | grep -E "^ *(---|PASS|FAIL|BLS verifier|garnish|slow|afterSpend:)|Error|revert" || true

echo "== receipts"
RC=0; receipts || RC=$?
# every phase's own verdict: a FAIL line in any log, or a phase that did not reach its closing line, fails the run
for f in refusals spend after; do
  grep -q "FAIL" "$FIX/$f.log" && { echo "FAIL  $f.log has a FAIL line"; RC=1; }
done
grep -q "refusals: ALL PASS" "$FIX/refusals.log" || { echo "FAIL  refusals did not finish"; RC=1; }
grep -q "spend: ALL PASS" "$FIX/spend.log" || { echo "FAIL  spend did not finish"; RC=1; }
grep -q "afterSpend: ALL PASS" "$FIX/after.log" || { echo "FAIL  afterSpend did not finish"; RC=1; }
echo "PASS lines: refusals $(grep -c '^ *PASS' "$FIX/refusals.log"), spend $(grep -c '^ *PASS' "$FIX/spend.log"), afterSpend $(grep -c '^ *PASS' "$FIX/after.log")"
echo "== done (exit $RC)"
exit "$RC"
