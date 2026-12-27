// The checks `taxis-gate.mjs` makes on its arguments and on what it reads, as pure functions so they can be tested
// (tests/taxis-pool-checks.test.mjs).

/// The bech32 prefix of the Bitcoin network the lock history is read from: signet and testnet use `tb`.
export function checkHrp(hrp) {
  if (!['tb', 'bc', 'bcrt'].includes(hrp)) throw new Error('--hrp is tb (signet, testnet), bc (mainnet) or bcrt (regtest)');
  return hrp;
}

/// The lowest height in `from..to` at which the locks contract's note is of a header that is not on Bitcoin's chain, or
/// null. `notedAt(height)` is the 32 byte hash noted there (zero if none) and `hashAt(height)` the chain's, both in the
/// same byte order. A note that disagrees with the chain is a fork's header that the relay left unnoted: its wait stays
/// armed until the chain's header is noted at that height (`TaxisLocks.note` clears the one it replaces).
export async function lowestStaleNote({ notedAt, hashAt, from, to }) {
  const zero = /^(0x)?0*$/;
  let lowest = null;
  for (let top = to; top >= from; top -= 8) {
    const heights = [];
    for (let h = top; h > top - 8 && h >= from; h--) heights.push(h);
    const rows = await Promise.all(heights.map(async (h) => [h, String(await notedAt(h)), String(await hashAt(h))]));
    for (const [h, noted, chain] of rows) {
      if (!zero.test(noted) && noted.replace(/^0x/, '').toLowerCase() !== chain.replace(/^0x/, '').toLowerCase()) lowest = h;
    }
  }
  return lowest;
}
