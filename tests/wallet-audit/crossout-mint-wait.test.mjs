// A cross-out's mint on Bitcoin (the 0x6F) waits for the guest's block time rule. The relay guest folds a 0x6F only in a block whose
// cut-off has reached the cross-out's Ethereum time (contracts/sp1/pool-s/cxfer-core/src/gate_scan.rs):
//
//   pub fn advance_block_time(&mut self, header: &[u8]) -> u64 {
//       self.block_times.rotate_left(1);
//       self.block_times[MTP_WINDOW - 1] = u32::from_le_bytes(header[68..72]...);
//       let mut sorted = self.block_times; sorted.sort_unstable();
//       self.cutoff = self.cutoff.max((sorted[MTP_WINDOW / 2] as u64).saturating_sub(ADMIT_MARGIN));
//   crossout_entry:   Some(time) if word_time(&time) <= self.cutoff => Some(dest_commitment),   _ => None   (folds nothing)
//   genesis_at(height): block_times all zero, cutoff 0
//
// with MTP_WINDOW = 11 and ADMIT_MARGIN = 2 * 60 * 60. A mint mined before its entry is admitted folds nothing: its fee and its commit
// output are spent and no note is made. dapp/pool-v2/exits.js crossoutMintReasons says whether to wait; what is checked here is that the
// wallet's one builder of that transaction, dapp/pool-v2/btc-envelopes.js buildCrossoutMintReveal, takes the rule's inputs and builds
// nothing while it says to wait. The guest's rule is transcribed below in a few lines from the Rust quoted above (no guest runs here).
//   node tests/wallet-audit/crossout-mint-wait.test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { sha256, bytesToHex as hex } from '../../dapp/vendor/tacit-deps.min.js';
import { crossoutMintReasons, CROSSOUT_WINDOW, CROSSOUT_MARGIN_SECS } from '../../dapp/pool-v2/exits.js';
import * as E from '../../dapp/pool-v2/btc-envelopes.js';
import { t, done } from './harness.mjs';

const enc = (s) => new TextEncoder().encode(s);
const key = (label) => new Uint8Array(sha256(enc(`wallet-audit/mint-wait/${label}`)));
const AUX = new Uint8Array(32).fill(7);
const GATE = '0x' + '9a'.repeat(20), bridgeId = E.gateBridgeId(1n, GATE), UNITS = 5_000_000n, destKey = E.xonlyOf(key('my bitcoin key'));
const fund = (label, value) => ({ txid: hex(sha256(enc(`wallet-audit/mint-wait/${label}`))), vout: 0, value, priv: key('funding'), type: 'p2wpkh' });
const change = E.p2trScript(E.xonlyOf(key('funding')));
const plan = E.prepareCrossoutMint({ asset: bridgeId, claimId: key('claim'), units: UNITS, destKey, carrierPriv: key('carrier') });
const commit = E.buildCommitTx({ commits: [plan.commit], funding: [fund('fund', 200_000)], change: { value: 200_000 - plan.commit.value - 2_000, script: change }, aux: AUX });
const at = { commitOutpoint: { txid: commit.txid, vout: 0 }, funding: [fund('fund 2', 3_000)], outputs: [{ value: 2_000, script: change }], aux: AUX };
const reveal = (admission, over = {}) => E.buildCrossoutMintReveal(plan, { ...at, ...over, ...(admission === undefined ? {} : { admission }) });

// the constants are the guest's
{
  const rs = readFileSync(new URL('../../contracts/sp1/pool-s/cxfer-core/src/gate_scan.rs', import.meta.url), 'utf8');
  assert.match(rs, /pub const ADMIT_MARGIN: u64 = 2 \* 60 \* 60;/);
  assert.match(rs, /self\.cutoff = self\.cutoff\.max\(\(sorted\[MTP_WINDOW \/ 2\] as u64\)\.saturating_sub\(ADMIT_MARGIN\)\);/);
  assert.match(rs, /Some\(time\) if word_time\(&time\) <= self\.cutoff => Some\(dest_commitment\),/);
  assert.equal(Number(rs.match(/const MTP_WINDOW: usize = (\d+);/)?.[1]), CROSSOUT_WINDOW);
  assert.equal(CROSSOUT_MARGIN_SECS, 2 * 60 * 60);
}
/** The guest's state over the blocks reflected after genesis: `advance(time)` is advance_block_time, `admits(entryTime)` crossout_entry's test. */
function guest() {
  const g = { times: new Array(CROSSOUT_WINDOW).fill(0), cutoff: 0 };
  g.advance = (time) => {
    g.times.shift(); g.times.push(time);
    const sorted = [...g.times].sort((a, b) => a - b);
    g.cutoff = Math.max(g.cutoff, Math.max(0, sorted[(CROSSOUT_WINDOW - 1) / 2] - CROSSOUT_MARGIN_SECS));
    return g.cutoff;
  };
  g.admits = (entryTime) => entryTime <= g.cutoff;
  return g;
}
const G = 900_000, T0 = 1_800_000_000;
// twenty blocks ten minutes apart after the gate's genesis: the median of the last eleven is the fifteenth's time
const TIMES = Array.from({ length: 20 }, (_, i) => T0 + 600 * (i + 1)), CUTOFF = T0 + 600 * 15 - CROSSOUT_MARGIN_SECS;
const tip = (entryTime, times = TIMES) => ({ genesisHeight: G, tipHeight: G + times.length, times, entryTime });

await t('the mint reveal is not built without the block time rule\'s inputs', async () => {
  assert.throws(() => reveal(undefined), /btc-envelopes: a mint reveal is built against the block time rule: give admission/);
  assert.throws(() => reveal(null), /give admission/);
  assert.throws(() => reveal('now'), /give admission/);
  assert.throws(() => E.buildCrossoutMintReveal(plan), /give admission/);
  // an admission with a field missing is the rule's own refusal, not a pass
  for (const bad of [{}, { genesisHeight: G, tipHeight: G + 20, times: TIMES }, { genesisHeight: G, tipHeight: G + 20, entryTime: CUTOFF }, { tipHeight: G + 20, times: TIMES, entryTime: CUTOFF },
    { genesisHeight: G, tipHeight: G + 20, times: TIMES, entryTime: BigInt(CUTOFF) }, { genesisHeight: G, tipHeight: G + 20, times: TIMES, entryTime: String(CUTOFF) }]) {
    assert.throws(() => reveal(bad), (e) => e.wait === true && e.reasons.length === 1 && /not a number/.test(e.message));
  }
});

await t('while the guest would not count the mint the reveal is not built, and the reason is the rule\'s; nothing is signed first', async () => {
  const cases = {
    'one second past the cut-off': tip(CUTOFF + 1),
    'a cross-out made now': tip(TIMES.at(-1)),
    'the first five blocks after the gate\'s genesis admit nothing': { genesisHeight: G, tipHeight: G + 5, times: TIMES.slice(0, 5), entryTime: 1 },
    'nothing reflected yet': { genesisHeight: G, tipHeight: G, times: [], entryTime: 1 },
    'too few header times given': { genesisHeight: G, tipHeight: G + 20, times: TIMES.slice(-10), entryTime: CUTOFF },
    'a header time that is not a number': { genesisHeight: G, tipHeight: G + 20, times: [...TIMES.slice(0, 19), undefined], entryTime: CUTOFF },
  };
  for (const [why, admission] of Object.entries(cases)) {
    const want = crossoutMintReasons(admission);
    assert.equal(want.length, 1, why);
    assert.throws(() => reveal(admission), (e) => {
      assert.equal(e.wait, true, why); assert.deepEqual(e.reasons, want, why);
      assert.equal(e.message, `btc-envelopes: the mint reveal is not built yet: ${want[0]}`);
      return true;
    }, why);
    // the rule is asked before the inputs are read or signed: a reveal that could not be built for another reason says to wait all the same
    assert.throws(() => reveal(admission, { commitOutpoint: undefined, funding: [{ txid: '00'.repeat(32), vout: 0, value: 1, priv: key('planted') }] }), (e) => e.wait === true, why);
  }
  assert.match(crossoutMintReasons(cases['one second past the cut-off'])[0], /wait until the median time of the last eleven Bitcoin blocks passes/);
});

await t('once the rule passes the reveal is built: at the cut-off exactly, and the same transaction whatever passing inputs were given', async () => {
  assert.deepEqual(crossoutMintReasons(tip(CUTOFF)), []);
  const built = reveal(tip(CUTOFF));
  const env = E.parseCrossoutMintEnvelope(E.extractTaprootEnvelope(built.raw));
  assert.equal(hex(env.claimId), hex(plan.claimId)); assert.equal(env.units, UNITS);
  assert.equal(hex(E.p2trKeyOf(E.readTx(built.raw).outputs[0].spk)), hex(destKey), 'the note is homed to the cross-out\'s key');
  // the rule's inputs are no part of the transaction
  assert.equal(reveal(tip(1)).hex, built.hex);
  assert.equal(reveal(tip(CUTOFF, TIMES.slice(-11))).hex, built.hex, 'the last eleven header times are enough');
  assert.equal(reveal({ genesisHeight: G - 500, tipHeight: G + 20, times: TIMES, entryTime: CUTOFF }).hex, built.hex);
  // the other refusals of the builder stand once the rule passes
  assert.throws(() => reveal(tip(CUTOFF), { funding: [{ txid: '00'.repeat(32), vout: 0, value: 3_000, priv: key('planted') }] }), /a mint reveal is funded from P2WPKH coins/);
  assert.throws(() => E.buildCrossoutMintReveal({ flow: 'burn' }, { ...at, admission: tip(CUTOFF) }), /not a mint plan/);
});

await t('against the guest\'s rule: whenever the reveal is built, every later block admits the entry; with rising header times it is built exactly when the tip\'s block does', async () => {
  let seed = 0x5eed1234;
  const rnd = (n) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return seed % n; };
  let built = 0, waited = 0, early = 0;
  for (let round = 0; round < 24; round++) {
    const rising = round % 2 === 0, g = guest(), times = [];
    let time = T0 + rnd(100_000);
    for (let h = 1; h <= 30; h++) {
      // header times as Bitcoin allows them: rising by minutes, or (odd rounds) jumping back and forth by up to two hours
      time = rising ? time + 1 + rnd(1800) : Math.max(1, time + rnd(14_400) - 7_000);
      times.push(time);
      const cutoff = g.advance(time);
      if (h % 3) continue;
      for (const entryTime of [cutoff - 1, cutoff, cutoff + 1, cutoff + 1 + rnd(7200), Math.max(1, cutoff - rnd(5000))]) {
        if (entryTime < 1) continue;
        const admission = { genesisHeight: G, tipHeight: G + h, times: [...times], entryTime };
        let ok = true;
        try { reveal(admission); } catch (e) { assert.equal(e.wait, true); ok = false; }
        assert.equal(ok, crossoutMintReasons(admission).length === 0, 'the builder builds exactly when the rule gives no reason');
        if (ok) {
          built++;
          assert.ok(g.admits(entryTime), `built at height +${h} for an entry the guest admits there (cut-off ${cutoff}, entry ${entryTime})`);
          // and in every block after, whatever its header says (the cut-off never falls): the next block may be stamped far back or far ahead
          for (const next of [1, time - 7000, time + 7200]) { const later = guest(); for (const x of times) later.advance(x); later.advance(Math.max(1, next)); assert.ok(later.admits(entryTime)); }
        } else {
          waited++;
          // with rising times the tip's own median is the highest so far, so the rule waits only when the guest would not count it
          if (rising) assert.ok(!g.admits(entryTime), `waited at height +${h} though the guest admits it`);
          else if (g.admits(entryTime)) early++; // the guest's cut-off is the highest median so far; the wallet's is the tip's own, never later
        }
      }
    }
  }
  assert.ok(built > 60 && waited > 60, `${built} built, ${waited} waited (${early} of them only by the wallet's narrower read)`);
});

done('wallet-audit/crossout-mint-wait');
