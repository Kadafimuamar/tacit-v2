// The checks `taxis-gate.mjs` makes on its arguments and on what it reads.
//
//   node tests/taxis-pool-checks.test.mjs
import assert from 'node:assert/strict';
import { checkHrp, lowestStaleNote } from '../tools/taxis-pool-checks.mjs';

let passed = 0;
const test = (name, run) => { run(); passed++; console.log('  ok  ', name); };

test('the lock history reads the signet prefix by default and names the networks it knows', () => {
  assert.equal(checkHrp('tb'), 'tb');
  assert.equal(checkHrp('bc'), 'bc');
  assert.throws(() => checkHrp('xx'), /--hrp/);
});

// the locks contract's notes against the chain's headers: a fork's header left noted after the relay went back
const hashOf = (h) => '0x' + h.toString(16).padStart(64, '0');
const forkOf = (h) => '0x' + 'f0'.repeat(30) + h.toString(16).padStart(4, '0');
const chainAt = async (h) => hashOf(h).slice(2);
const zero = '0x' + '00'.repeat(32);

const staleTest = async (name, run) => { await run(); passed++; console.log('  ok  ', name); };

await staleTest('a note that is the chain\'s own header is not stale', async () => {
  const notedAt = async (h) => (h >= 95 ? hashOf(h) : zero);
  assert.equal(await lowestStaleNote({ notedAt, hashAt: chainAt, from: 80, to: 110 }), null);
});

await staleTest('a fork\'s header left noted is found, at the lowest such height, across batches of the scan', async () => {
  const notedAt = async (h) => (h >= 100 && h <= 104 ? forkOf(h) : h > 104 ? hashOf(h) : zero);
  assert.equal(await lowestStaleNote({ notedAt, hashAt: chainAt, from: 60, to: 120 }), 100);
  // only the window asked for is read
  assert.equal(await lowestStaleNote({ notedAt, hashAt: chainAt, from: 102, to: 120 }), 102);
  assert.equal(await lowestStaleNote({ notedAt, hashAt: chainAt, from: 105, to: 120 }), null);
});

await staleTest('no note at a height is not a stale one, and the byte case does not matter', async () => {
  assert.equal(await lowestStaleNote({ notedAt: async () => zero, hashAt: chainAt, from: 1, to: 40 }), null);
  const upper = async (h) => hashOf(h).toUpperCase().replace('0X', '0x');
  assert.equal(await lowestStaleNote({ notedAt: upper, hashAt: chainAt, from: 1, to: 40 }), null);
});

console.log(`${passed} checks passed`);
