// DeployPoolV2.Suite as the readback tools read a broadcast record: its members in the script's order, and the CREATE3 salt name
// (`tacit.pool-v2.<tag>.<name>`) of each member that CreateX lands. `deployer`, `taxisGate` and `tacitBlocks` are inputs, and
// `stream` lands through the CREATE2 factory (ZkStack.sol), so none of them has a salt name here.
// tests/pool-v2-deployment-entry.test.mjs holds both lists to contracts/poolv2/script/DeployPoolV2.s.sol, and `suiteProblems`
// does the same at run time.
export const SUITE = Object.freeze([
  'deployer', 'hasher', 'hasherH2', 'hasherH3', 'hasherClimb', 'bls', 'garnish', 'stream', 'verifier', 'pool', 'escrow', 'swapRouter',
  'boxes', 'adapter', 'v2Router', 'taxisGate', 'tacitBlocks', 'sp1Verifier',
]);
export const SALT_NAME = Object.freeze({
  hasher: 'hasher', hasherH2: 'hasher-h2', hasherH3: 'hasher-h3', hasherClimb: 'hasher-climb', bls: 'bls', garnish: 'garnish', verifier: 'verifier',
  pool: 'pool', escrow: 'escrow', swapRouter: 'swap-router', boxes: 'boxes', adapter: 'txbtc-adapter', v2Router: 'v2-router', sp1Verifier: 'sp1-verifier',
});

/** The member names of `struct Suite { ... }` in the script's source, in order. */
export function suiteOfScript(src) {
  const m = String(src).match(/struct Suite \{([^}]*)\}/);
  if (!m) throw new Error('no struct Suite in the script');
  return m[1].split('\n').map((l) => l.replace(/\/\/.*$/, '').trim()).filter(Boolean).map((l) => {
    const d = l.match(/^address\s+([A-Za-z0-9_]+);$/);
    if (!d) throw new Error(`a Suite member that is not an address: ${l}`);
    return d[1];
  });
}

/**
 * What in SUITE and SALT_NAME does not match the script's source: a member list other than the struct's, a salt name for a member
 * the struct does not have, or a salt name that `plan` does not predict (`saltOf(deployer, tag, "<name>")`). Empty when they match.
 */
export function suiteProblems(src) {
  const bad = [];
  const want = suiteOfScript(src);
  if (want.join(',') !== SUITE.join(',')) bad.push(`SUITE is [${SUITE.join(', ')}], the script's Suite is [${want.join(', ')}]`);
  for (const [member, salt] of Object.entries(SALT_NAME)) {
    if (!want.includes(member)) bad.push(`SALT_NAME names ${member}, which the Suite does not have`);
    if (!src.includes(`s.${member} = predict(deployer, saltOf(deployer, tag, "${salt}"))`)) bad.push(`plan does not predict ${member} at salt "${salt}"`);
  }
  return bad;
}
