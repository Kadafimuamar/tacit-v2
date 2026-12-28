// Tests of lc-archive.mjs against a beacon node made up here: a local HTTP server with canned objects.
//
//   node --test lc-archive.test.mjs
//
// The chain is a small made-up one with mainnet's presets (8192 slots a sync period, 512 keys a committee): the
// anchor is in sync period 100, and the fork after version 0x06000000 is to 0x07000000. Nothing leaves this machine.
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync, mkdirSync } from 'node:fs'
import http from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { better, chainOf, collect, describeUpdate, missingPackages, serve } from './lc-archive.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const SCRIPT = join(HERE, 'lc-archive.mjs')
const PERIOD = 8192
const P0 = 100
const ANCHOR_SLOT = P0 * PERIOD + 1344
const [BEFORE, GLOAS] = ['0x06000000', '0x07000000']
const NO_DATE = '18446744073709551615'

// SSZ by hand, apart from the script's own
const sha = (...parts) => parts.reduce((h, p) => h.update(p), createHash('sha256')).digest()
const hex = (b) => '0x' + Buffer.from(b).toString('hex')
const unhex = (s) => Buffer.from(s.slice(2), 'hex')
const u64 = (n) => {
  const b = Buffer.alloc(32)
  b.writeBigUInt64LE(BigInt(n))
  return b
}
const merkle = (leaves) => (leaves.length === 1 ? leaves[0] : merkle(leaves.flatMap((x, i) => (i % 2 ? [sha(leaves[i - 1], x)] : []))))
const word = (label) => hex(sha(Buffer.from(String(label))))
const keyRoot = (k) => sha(unhex(k).subarray(0, 32), unhex(k).subarray(32), Buffer.alloc(16))
const committees = new Map()
function committee(seed) {
  if (!committees.has(seed)) {
    const key = (i) => hex(Buffer.concat([sha(Buffer.from(`${seed}:${i}`)), sha(Buffer.from(`${seed}:${i}:b`)).subarray(0, 16)]))
    committees.set(seed, { pubkeys: Array.from({ length: 512 }, (_, i) => key(i)), aggregate_pubkey: key('all') })
  }
  return committees.get(seed)
}
const committeeRoot = (c) => sha(merkle(c.pubkeys.map(keyRoot)), keyRoot(c.aggregate_pubkey))
const header = (slot, state_root = word(`state ${slot}`)) => ({ slot: String(slot), proposer_index: '7', parent_root: word(`parent ${slot}`), state_root, body_root: word(`body ${slot}`) })
const headerRoot = (h) => merkle([u64(h.slot), u64(h.proposer_index), unhex(h.parent_root), unhex(h.state_root), unhex(h.body_root), u64(0), u64(0), u64(0)])

// the anchor's bootstrap: a Fulu-shaped one, its committee at node 22 of depth 6 in the header's state
function bootstrapOf(seed = 'anchor') {
  const current = committee(seed)
  const branch = Array.from({ length: 6 }, (_, i) => word(`branch ${i}`))
  let [node, at] = [committeeRoot(current), 22]
  for (const sibling of branch) {
    node = at & 1 ? sha(unhex(sibling), node) : sha(node, unhex(sibling))
    at >>= 1
  }
  const beacon = header(ANCHOR_SLOT, hex(node))
  return { element: { version: 'fulu', data: { header: { beacon, execution: {}, execution_branch: [] }, current_sync_committee: current, current_sync_committee_branch: branch } }, anchor: hex(headerRoot(beacon)) }
}
const BOOT = bootstrapOf()

// one update of sync period `p`: `signed` of the 512 committee bits set, a finality branch that is non-zero or all zero
function update(p, { signed = 500, finality = true, next = `committee ${p + 1}`, at = 40, signatureAt = at + 1 } = {}) {
  const bits = Buffer.alloc(64)
  for (let i = 0; i < signed; i++) bits[i >> 3] |= 1 << (i & 7)
  return {
    version: 'fulu',
    data: {
      attested_header: { beacon: header(p * PERIOD + at), execution: {}, execution_branch: [] },
      next_sync_committee: committee(next),
      next_sync_committee_branch: Array.from({ length: 6 }, (_, i) => word(`next ${p} ${i}`)),
      finalized_header: { beacon: header(p * PERIOD + at - 20), execution: {}, execution_branch: [] },
      finality_branch: Array.from({ length: 7 }, (_, i) => (finality ? word(`finality ${p} ${i}`) : hex(Buffer.alloc(32)))),
      sync_aggregate: { sync_committee_bits: hex(bits), sync_committee_signature: hex(Buffer.alloc(96, 1)) },
      signature_slot: String(p * PERIOD + signatureAt),
    },
  }
}

const schedule = (gloasEpoch) => [
  { previous_version: '0x00000000', current_version: '0x00000000', epoch: '0' },
  { previous_version: '0x05000000', current_version: BEFORE, epoch: '1000' },
  ...(gloasEpoch === undefined ? [] : [{ previous_version: BEFORE, current_version: GLOAS, epoch: String(gloasEpoch) }]),
  { previous_version: GLOAS, current_version: '0x08000000', epoch: NO_DATE },
]

// A beacon node: `updates` maps the period an element is sent for to the element; `past` is what it answers when
// asked from a period after its newest (400 as Lighthouse does, or an empty list as Lodestar does).
async function node({ periods = [], updates, bootstrap = BOOT, head, gloasEpoch, past = 400 } = {}) {
  const state = {
    updates: updates ?? new Map(periods.map((p) => [p, update(p)])),
    bootstrap,
    head,
    schedule: schedule(gloasEpoch),
    past,
    finality: { version: 'fulu', data: { attested_header: { beacon: header(1) }, signature_slot: '2', note: 'the node\'s own finality update' } },
    hits: [],
  }
  const server = http.createServer((req, res) => {
    state.hits.push(`${req.method} ${req.url}`)
    const url = new URL(req.url, 'http://x')
    const send = (status, body, type = 'application/json') => {
      res.writeHead(status, { 'content-type': type, 'x-node': 'made up' })
      res.end(typeof body === 'string' ? body : JSON.stringify(body))
    }
    const newest = Math.max(...state.updates.keys(), -1)
    if (url.pathname === '/eth/v1/beacon/light_client/updates') {
      const [start, count] = [Number(url.searchParams.get('start_period')), Number(url.searchParams.get('count'))]
      if (start > newest && state.past === 400) return send(400, { code: 400, message: 'BAD_REQUEST: Invalid sync committee period requested' })
      const sent = [...state.updates].filter(([p]) => p >= start && p < start + Math.min(count, 128)).sort((a, b) => a[0] - b[0])
      return send(200, sent.map(([, element]) => element))
    }
    if (url.pathname.startsWith('/eth/v1/beacon/light_client/bootstrap/')) {
      const asked = url.pathname.split('/').pop()
      if (state.bootstrap && asked === state.bootstrap.anchor) return send(200, state.bootstrap.element)
      return send(404, { code: 404, message: `NOT_FOUND: Block root ${asked} not found` })
    }
    if (url.pathname === '/eth/v1/beacon/headers/head') {
      const slot = state.head ?? newest * PERIOD + 60
      return send(200, { data: { root: word('head'), canonical: true, header: { message: header(slot), signature: '0x' } } })
    }
    if (url.pathname === '/eth/v1/config/fork_schedule') return send(200, { data: state.schedule })
    if (url.pathname === '/eth/v1/beacon/light_client/finality_update') return send(200, state.finality)
    if (url.pathname === '/echo') {
      const chunks = []
      req.on('data', (c) => chunks.push(c))
      return req.on('end', () => send(200, { method: req.method, body: Buffer.concat(chunks).toString(), accept: req.headers.accept ?? null }, 'text/plain; charset=utf-8'))
    }
    send(404, { code: 404, message: 'NOT_FOUND' })
  })
  await new Promise((done) => server.listen(0, '127.0.0.1', done))
  state.url = `http://127.0.0.1:${server.address().port}`
  state.close = () => new Promise((done) => (server.closeAllConnections(), server.close(done)))
  state.asked = (part) => state.hits.filter((h) => h.includes(part))
  return state
}

// a scratch folder, a pin file that holds the made-up chain's constants, and the things to close when the test ends
function setup(t, { beforeGloas = BEFORE } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'lc-archive-test-'))
  const nodes = []
  t.after(async () => {
    for (const n of nodes) await n.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const pin = join(dir, 'pin.json')
  writeFileSync(pin, JSON.stringify({ anchor_root: BOOT.anchor, anchor_slot: ANCHOR_SLOT, before_gloas_version: beforeGloas }))
  return {
    dir: join(dir, 'archive'),
    scratch: dir,
    pin,
    node: async (options) => (nodes.push(await node(options)), nodes.at(-1)),
    closing: (thing) => nodes.push(thing),
  }
}
const noWitness = async () => assert.fail('the witness command must not be run')
const run = (s, urls, more = {}) => collect({ beaconUrls: urls.map((n) => n.url), dir: s.dir, pin: s.pin, witness: noWitness, retryWaits: [], log: () => {}, ...more })
const stored = (s, p) => JSON.parse(readFileSync(join(s.dir, 'updates', `${p}.json`), 'utf8'))
const sum = (file) => createHash('sha256').update(readFileSync(file)).digest('hex')
// every file under a folder with its bytes and its modification time
const snapshot = (dir, at = '') =>
  readdirSync(join(dir, at), { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? snapshot(dir, join(at, e.name)) : [[join(at, e.name), sum(join(dir, at, e.name)), statSync(join(dir, at, e.name)).mtimeMs]],
  )
// a witness file as fork-witness.mjs writes one, signed in sync period `p`
const witnessOf = (p, epoch, version = GLOAS) => ({
  update: { attested_header: { beacon: header(p * PERIOD + 40) }, sync_aggregate: { sync_committee_bits: '0xff', sync_committee_signature: '0x00' }, signature_slot: String(p * PERIOD + 41) },
  epoch: String(epoch),
  version,
  branch: Array.from({ length: 5 }, (_, i) => word(`fork ${i}`)),
})

test('collect stores the bootstrap and every period, and a second run stores nothing', async (t) => {
  const s = setup(t)
  const n = await s.node({ periods: [100, 101, 102] })
  const a = await run(s, [n])
  assert.equal(a.code, 0, a.problems.join('\n'))
  assert.deepEqual([a.newly, a.replaced, a.witness], [3, 0, 'not yet due'])
  assert.equal(a.summary, 'lc-archive: bootstrap held, periods 100..102 held, 3 newly stored, 0 replaced, witness: not yet due')
  // each file is the element as the node sent it
  for (const p of [100, 101, 102]) assert.deepEqual(stored(s, p), n.updates.get(p))
  assert.deepEqual(JSON.parse(readFileSync(join(s.dir, 'bootstrap.json'), 'utf8')), BOOT.element)
  // the manifest says of each period what the file holds
  const manifest = JSON.parse(readFileSync(join(s.dir, 'manifest.json'), 'utf8'))
  assert.deepEqual(Object.keys(manifest.updates), ['100', '101', '102'])
  assert.deepEqual(manifest.updates[101], {
    file: 'updates/101.json',
    sha256: sum(join(s.dir, 'updates', '101.json')),
    attested_slot: 101 * PERIOD + 40,
    signature_slot: 101 * PERIOD + 41,
    participants: 500,
    committee_size: 512,
    finality_branch: true,
    next_sync_committee_root: hex(committeeRoot(committee('committee 102'))),
  })
  assert.equal(manifest.anchor, BOOT.anchor)
  assert.equal(manifest.anchor_period, 100)
  assert.equal(manifest.bootstrap.sha256, sum(join(s.dir, 'bootstrap.json')))
  assert.equal(manifest.bootstrap.current_sync_committee_root, hex(committeeRoot(committee('anchor'))))
  assert.equal(manifest.fork_witness, null)

  const before = snapshot(s.dir)
  n.hits.length = 0
  const b = await run(s, [n])
  assert.equal(b.code, 0, b.problems.join('\n'))
  assert.deepEqual([b.newly, b.replaced], [0, 0])
  assert.deepEqual(snapshot(s.dir), before, 'no file changed, the manifest included')
  assert.deepEqual(n.asked('/bootstrap/'), [], 'the bootstrap is fetched once')
  // the second run asks from the period before the newest held, not from the anchor's again
  assert.match(n.asked('/updates?')[0], /start_period=101&count=128/)
})

test('an update is of one period, and of how many signed it', () => {
  const d = describeUpdate(update(101, { signed: 345, finality: false }))
  assert.deepEqual([d.period, d.participants, d.committee_size, d.finality_branch], [101, 345, 512, false])
  assert.throws(() => describeUpdate(update(101, { at: PERIOD - 1 })), /attested slot 835583 is of sync period 101 and its signature slot 835584 of sync period 102/)
  assert.throws(() => describeUpdate({ version: 'fulu', data: {} }), /not a \{version, data\} light-client update/)
  // better: a finality branch first, then more signers
  const u = (finality_branch, participants) => ({ finality_branch, participants })
  assert.equal(better(u(true, 300), u(false, 512)), true)
  assert.equal(better(u(false, 512), u(true, 300)), false)
  assert.equal(better(u(true, 501), u(true, 500)), true)
  assert.equal(better(u(true, 500), u(true, 500)), false)
  assert.equal(better(u(false, 499), u(false, 500)), false)
})

test('a better update replaces the stored one, which is kept aside; a worse one does not', async (t) => {
  const s = setup(t)
  const n = await s.node({ updates: new Map([[100, update(100, { signed: 400 })], [101, update(101, { signed: 400, finality: false })], [102, update(102, { signed: 400 })]]) })
  assert.equal((await run(s, [n])).code, 0)
  const old = Object.fromEntries([100, 101, 102].map((p) => [p, { text: readFileSync(join(s.dir, 'updates', `${p}.json`), 'utf8'), sha256: sum(join(s.dir, 'updates', `${p}.json`)) }]))

  n.updates.set(100, update(100, { signed: 450 })) // more signers: better
  n.updates.set(101, update(101, { signed: 380, finality: true })) // a finality branch where there was none: better, with fewer signers
  n.updates.set(102, update(102, { signed: 390 })) // fewer signers: worse
  const a = await run(s, [n], { all: true })
  assert.equal(a.code, 0, a.problems.join('\n'))
  assert.deepEqual([a.newly, a.replaced], [0, 2])
  assert.deepEqual(stored(s, 100), n.updates.get(100))
  assert.deepEqual(stored(s, 101), n.updates.get(101))
  assert.equal(readFileSync(join(s.dir, 'updates', '102.json'), 'utf8'), old[102].text, 'the worse one is not taken')
  // the replaced files, by period and sha256, as they were
  assert.deepEqual(readdirSync(join(s.dir, 'updates', 'replaced')).sort(), [`100.${old[100].sha256}.json`, `101.${old[101].sha256}.json`])
  for (const p of [100, 101]) assert.equal(readFileSync(join(s.dir, 'updates', 'replaced', `${p}.${old[p].sha256}.json`), 'utf8'), old[p].text)
  const manifest = JSON.parse(readFileSync(join(s.dir, 'manifest.json'), 'utf8'))
  assert.deepEqual([manifest.updates[100].participants, manifest.updates[101].finality_branch, manifest.updates[102].participants], [450, true, 400])

  // no finality branch, though every key signed: worse than a stored one that has it. And an equal one is not taken.
  n.updates.set(101, update(101, { signed: 512, finality: false }))
  n.updates.set(100, update(100, { signed: 450, at: 90 }))
  const kept = snapshot(s.dir)
  const b = await run(s, [n], { all: true })
  assert.deepEqual([b.code, b.newly, b.replaced], [0, 0, 0])
  assert.deepEqual(snapshot(s.dir), kept)
})

test('without --all only the newest periods are asked for again, and the newest is replaced by a better one', async (t) => {
  const s = setup(t)
  const n = await s.node({ updates: new Map([[100, update(100)], [101, update(101)], [102, update(102, { signed: 350 })]]) })
  await run(s, [n])
  n.updates.set(100, update(100, { signed: 512 }))
  n.updates.set(102, update(102, { signed: 505 }))
  n.updates.set(103, update(103))
  n.hits.length = 0
  const a = await run(s, [n])
  assert.deepEqual([a.code, a.newly, a.replaced], [0, 1, 1])
  assert.equal(describeUpdate(stored(s, 100)).participants, 500, 'period 100 was not asked for')
  assert.equal(describeUpdate(stored(s, 102)).participants, 505)
  assert.deepEqual(n.asked('/updates?').map((h) => h.split('?')[1]), ['start_period=101&count=128', 'start_period=104&count=128'])
})

test('a gap is exit 1 and names the period', async (t) => {
  const s = setup(t)
  const n = await s.node({ periods: [100, 101, 103] })
  const a = await run(s, [n])
  assert.equal(a.code, 1)
  assert.equal(a.problems.length, 1)
  assert.match(a.problems[0], /^sync period 102 is missing: the periods held do not run without a gap from 100 to 103$/)
  assert.match(a.summary, /periods 100\.\.103 held \(1 missing\), 3 newly stored, 0 replaced, witness: not yet due; 1 problem, above$/)
  // what the node did serve is kept, and the next run asks from the missing period
  assert.deepEqual(readdirSync(join(s.dir, 'updates')).sort(), ['100.json', '101.json', '103.json'])
  n.updates.set(102, update(102))
  n.hits.length = 0
  const b = await run(s, [n])
  assert.deepEqual([b.code, b.newly], [0, 1])
  assert.match(n.asked('/updates?')[0], /start_period=102&/)
})

test('a node that no longer serves the anchor period, or stops short of the chain, is exit 1', async (t) => {
  const s = setup(t)
  // the anchor's period is gone from the node and was never stored
  const pruned = await s.node({ periods: [101, 102] })
  const a = await run(s, [pruned])
  assert.equal(a.code, 1)
  assert.ok(a.problems.some((p) => /^sync period 100 is missing/.test(p)), a.problems.join('\n'))

  // the chain is in period 105 and the node's newest update is of period 102
  const s2 = setup(t)
  const stale = await s2.node({ periods: [100, 101, 102], head: 105 * PERIOD + 9 })
  const b = await run(s2, [stale])
  assert.equal(b.code, 1)
  assert.deepEqual(b.problems, ['sync period 103 is missing: the chain is in sync period 105 and the newest period held is 102'])
  // one period behind is the start of a period, before its first update: no problem
  stale.head = 103 * PERIOD + 1
  assert.equal((await run(s2, [stale])).code, 0)
})

test('an element that is not of the period it is sent for is exit 1 and is not stored', async (t) => {
  const s = setup(t)
  // sent as period 101: attested in the last slot of 101, signed in the first of 102
  const n = await s.node({ updates: new Map([[100, update(100)], [101, update(101, { at: PERIOD - 1 })], [102, update(102)]]) })
  const a = await run(s, [n])
  assert.equal(a.code, 1)
  assert.match(a.problems[0], /sent after period 100 an element that is no update of one period: its attested slot \d+ is of sync period 101 and its signature slot \d+ of sync period 102/)
  assert.ok(a.problems.some((p) => /^sync period 101 is missing/.test(p)))
  assert.equal(existsSync(join(s.dir, 'updates', '101.json')), false)

  // sent in the place of period 101: an update of period 99, before the anchor's
  const s2 = setup(t)
  const m = await s2.node({ updates: new Map([[100, update(100)], [101, update(99)], [102, update(102)]]) })
  const b = await run(s2, [m])
  assert.equal(b.code, 1)
  assert.match(b.problems[0], /asked for sync periods 100 on, sent after period 100 an update of sync period 99: it is not stored/)
  assert.deepEqual(readdirSync(join(s2.dir, 'updates')).sort(), ['100.json', '102.json'])
})

test('two nodes that disagree on a next sync committee are exit 1; two that agree give the better update', async (t) => {
  const s = setup(t)
  const one = await s.node({ periods: [100, 101, 102] })
  const two = await s.node({ updates: new Map([[100, update(100)], [101, update(101, { next: 'another chain' })], [102, update(102)]]) })
  const a = await run(s, [one, two])
  assert.equal(a.code, 1)
  assert.match(a.problems[0], /^the nodes disagree on the next sync committee of sync period 101 \(0x[0-9a-f]{64} at http:\S+, 0x[0-9a-f]{64} at http:\S+\): nothing is stored for it$/)
  assert.equal(existsSync(join(s.dir, 'updates', '101.json')), false)
  assert.deepEqual(readdirSync(join(s.dir, 'updates')).sort(), ['100.json', '102.json'])

  // the same committees, and the second node's update of period 102 has more signers
  const s2 = setup(t)
  const first = await s2.node({ periods: [100, 101, 102] })
  const second = await s2.node({ updates: new Map([[100, update(100)], [101, update(101)], [102, update(102, { signed: 510 })]]) })
  const b = await run(s2, [first, second])
  assert.equal(b.code, 0, b.problems.join('\n'))
  assert.equal(b.newly, 3)
  assert.deepEqual(stored(s2, 102), second.updates.get(102))
  assert.deepEqual(stored(s2, 101), first.updates.get(101))

  // a node that names another committee than the file held: the file is kept, and it is exit 1
  first.updates.set(102, update(102, { signed: 512, next: 'another chain' }))
  second.updates.set(102, update(102, { signed: 512, next: 'another chain' }))
  const c = await run(s2, [first, second])
  assert.equal(c.code, 1)
  assert.match(c.problems[0], /^the update held for sync period 102 names the next sync committee 0x[0-9a-f]{64}, the node's 0x[0-9a-f]{64}: the one held is kept$/)
  assert.equal(describeUpdate(stored(s2, 102)).participants, 510)
})

test("a bootstrap that is not the anchor's is refused", async (t) => {
  const s = setup(t)
  // the same header (so the same root), another committee: its branch does not reach the state root
  const forged = structuredClone(BOOT)
  forged.element.data.current_sync_committee = committee('another')
  const good = await s.node({ periods: [100] })
  const bad = await s.node({ periods: [100], bootstrap: forged })
  const a = await run(s, [bad, good])
  assert.equal(a.code, 1)
  assert.match(a.problems[0], /sent, for the anchor 0x[0-9a-f]{64}, a bootstrap that is not the anchor's: its committee branch does not reach the header's state root/)
  // the good node's is stored all the same
  assert.deepEqual(JSON.parse(readFileSync(join(s.dir, 'bootstrap.json'), 'utf8')), BOOT.element)

  // a bootstrap of another block is refused, and none is stored
  const s2 = setup(t)
  const other = structuredClone(BOOT)
  other.element.data.header.beacon.proposer_index = '8'
  const wrong = await s2.node({ periods: [100], bootstrap: other })
  const b = await run(s2, [wrong])
  assert.equal(b.code, 1)
  assert.ok(b.problems.some((p) => /its header hashes to 0x[0-9a-f]{64}, not to the anchor root/.test(p)), b.problems.join('\n'))
  assert.equal(existsSync(join(s2.dir, 'bootstrap.json')), false)
  assert.match(b.summary, /bootstrap MISSING/)

  // a build that pins Gloas has its anchor in a format whose branch is not folded here: two nodes are held to each other
  const s3 = setup(t, { beforeGloas: null })
  const x = await s3.node({ periods: [100] })
  const y = await s3.node({ periods: [100], bootstrap: forged })
  const c = await run(s3, [x, y])
  assert.equal(c.code, 1)
  assert.match(c.problems[0], /^the nodes disagree on the anchor's sync committee \(0x[0-9a-f]{64} at \S+, 0x[0-9a-f]{64} at \S+\): no bootstrap is stored$/)
  assert.equal(existsSync(join(s3.dir, 'bootstrap.json')), false)
})

test('a stored file that was changed, or does not read, is exit 1', async (t) => {
  const s = setup(t)
  const n = await s.node({ periods: [100, 101, 102] })
  await run(s, [n])
  // another valid update of period 100 put in place by hand: not the file the manifest names
  writeFileSync(join(s.dir, 'updates', '100.json'), JSON.stringify(update(100, { signed: 512 })) + '\n')
  const a = await run(s, [n])
  assert.equal(a.code, 1)
  assert.match(a.problems[0], /^updates\/100\.json \(sync period 100\) is not the file the manifest names/)

  // a file cut short: it counts as not held, and the node's update takes its place, the cut file kept aside
  const s2 = setup(t)
  const m = await s2.node({ periods: [100, 101, 102] })
  await run(s2, [m])
  writeFileSync(join(s2.dir, 'updates', '101.json'), '{"version":"fulu","data":{"attested_')
  const cut = sum(join(s2.dir, 'updates', '101.json'))
  const b = await run(s2, [m])
  assert.equal(b.code, 1)
  assert.match(b.problems[0], /^updates\/101\.json \(sync period 101\) does not read as that period's update/)
  assert.equal(b.replaced, 1)
  assert.deepEqual(stored(s2, 101), m.updates.get(101))
  assert.ok(existsSync(join(s2.dir, 'updates', 'replaced', `101.${cut}.json`)))
  assert.equal((await run(s2, [m])).code, 0, 'the run after is clean')
})

test('an update signed by less than two thirds is stored and is exit 1', async (t) => {
  const s = setup(t)
  const n = await s.node({ updates: new Map([[100, update(100)], [101, update(101, { signed: 341 })], [102, update(102, { signed: 342 })]]) })
  const a = await run(s, [n])
  assert.equal(a.code, 1)
  assert.equal(a.problems.length, 1)
  assert.match(a.problems[0], /^the update held for sync period 101 is signed by 341 of 512, less than two thirds/)
  assert.equal(a.newly, 3)
})

test('the witness command is run once when the fork is past, and not when a witness is held', async (t) => {
  const s = setup(t)
  const epoch = 103 * 256 // the first epoch of sync period 103
  const n = await s.node({ periods: [100, 101, 102, 103], gloasEpoch: epoch, head: 103 * PERIOD + 50 })
  const calls = []
  const witness = async (call) => {
    calls.push(call)
    writeFileSync(call.out, JSON.stringify(witnessOf(call.period, epoch)))
    return { ok: true, text: 'wrote' }
  }
  const a = await run(s, [n], { witness })
  assert.equal(a.code, 0, a.problems.join('\n'))
  assert.equal(a.witness, 'held')
  assert.deepEqual(calls, [{ period: 103, beaconUrl: n.url, out: join(s.dir, 'fork-witness.json') }])
  const manifest = JSON.parse(readFileSync(join(s.dir, 'manifest.json'), 'utf8'))
  assert.deepEqual(manifest.fork_witness, { file: 'fork-witness.json', sha256: sum(join(s.dir, 'fork-witness.json')), epoch, version: GLOAS, signature_slot: 103 * PERIOD + 41 })

  // held: the command is not run again
  const b = await run(s, [n], { witness: noWitness })
  assert.deepEqual([b.code, b.witness], [0, 'held'])
  assert.match(b.summary, /witness: held$/)
})

test('the witness command is not run while the fork is in the future or has no date', async (t) => {
  const s = setup(t)
  // listed for epoch 26368, and the chain is one slot before it
  const n = await s.node({ periods: [100, 101, 102], gloasEpoch: 103 * 256, head: 103 * PERIOD - 1 })
  const a = await run(s, [n], { witness: noWitness })
  assert.deepEqual([a.code, a.witness], [0, 'not yet due'])
  // listed with the far-future epoch
  n.schedule = schedule(NO_DATE)
  assert.deepEqual([(await run(s, [n])).witness, existsSync(join(s.dir, 'fork-witness.json'))], ['not yet due', false])
  // not listed at all
  n.schedule = schedule()
  assert.equal((await run(s, [n])).witness, 'not yet due')
  // a build that pins Gloas takes no witness, whatever the schedule says
  const s2 = setup(t, { beforeGloas: null })
  const m = await s2.node({ periods: [100, 101, 102, 103], gloasEpoch: 103 * 256, head: 103 * PERIOD + 50 })
  const b = await run(s2, [m], { witness: noWitness })
  assert.deepEqual([b.code, b.witness], [0, 'not needed'])
})

test('the next period is tried when the script says the update of the first is from before the fork', async (t) => {
  const s = setup(t)
  const epoch = 103 * 256 + 10 // inside sync period 103
  const n = await s.node({ periods: [100, 101, 102, 103, 104], gloasEpoch: epoch, head: 104 * PERIOD + 50 })
  const calls = []
  const witness = async (call) => {
    calls.push(call.period)
    if (call.period === 103) return { ok: false, text: `fork-witness: the node's update of sync period 103 (header at slot ${103 * PERIOD + 40}) is from before Gloas: take --update-period 104\n` }
    writeFileSync(call.out, JSON.stringify(witnessOf(104, epoch)))
    return { ok: true, text: '' }
  }
  const a = await run(s, [n], { witness })
  assert.equal(a.code, 0, a.problems.join('\n'))
  assert.deepEqual(calls, [103, 104])
  assert.equal(a.witness, 'held')
})

test('a witness that cannot be made once the fork is live is exit 1, and says the window is about 27 hours', async (t) => {
  const s = setup(t)
  const epoch = 103 * 256
  const n = await s.node({ periods: [100, 101, 102, 103], gloasEpoch: epoch, head: 103 * PERIOD + 50 })
  const calls = []
  const witness = async (call) => {
    calls.push(call.period)
    return { ok: false, text: 'fork-witness: the node serves no light-client update for sync period 103\n' }
  }
  const a = await run(s, [n], { witness })
  assert.equal(a.code, 1)
  assert.deepEqual(calls, [103], 'another failure than "from before Gloas" does not go on to the next period')
  assert.equal(a.witness, 'MISSING')
  assert.equal(a.problems.length, 1)
  assert.match(a.problems[0], /^FORK WITNESS MISSING\. The fork after version 0x06000000 began at epoch 26368 \(slot 843776, sync period 103\)/)
  assert.match(a.problems[0], /about 27 hours; the chain is at slot 843826, 8142 slots before that period ends/)
  assert.match(a.problems[0], /serves no light-client update for sync period 103/)
  assert.match(a.summary, /witness: MISSING; 1 problem, above$/)
  // with two nodes the command is run for each, the first period only
  const second = await s.node({ periods: [100, 101, 102, 103], gloasEpoch: epoch, head: 103 * PERIOD + 50 })
  calls.length = 0
  await run(s, [n, second], { witness })
  assert.deepEqual(calls, [103, 103])
  // and once the period is over the message says so
  n.head = 104 * PERIOD + 3
  n.updates.set(104, update(104))
  const late = await run(s, [n], { witness })
  assert.match(late.problems[0], /that period ended at slot 851968 and the chain is at slot 851971/)
})

test('a witness held that the walk cannot take is exit 1', async (t) => {
  const s = setup(t)
  const epoch = 103 * 256
  const n = await s.node({ periods: [100, 101, 102, 103, 104], gloasEpoch: epoch, head: 104 * PERIOD + 50 })
  await run(s, [n], { witness: async (call) => (writeFileSync(call.out, JSON.stringify(witnessOf(103, epoch))), { ok: true, text: '' }) })
  const file = join(s.dir, 'fork-witness.json')
  // signed one period on, for a fork that began with a period
  writeFileSync(file, JSON.stringify(witnessOf(104, epoch)))
  const a = await run(s, [n])
  assert.deepEqual([a.code, a.witness], [1, 'NOT USABLE'])
  assert.match(a.problems[0], /^fork-witness\.json is held, but it is signed in sync period 104, and a walk from the anchor holds the committees of periods 102 to 103 at most/)
  // names another epoch than the node's schedule
  writeFileSync(file, JSON.stringify(witnessOf(103, epoch + 256)))
  assert.match((await run(s, [n])).problems[0], /it names epoch 26624 and version 0x07000000, the node's fork schedule epoch 26368 and version 0x07000000/)
  // not a witness
  writeFileSync(file, '{"update":{}}')
  assert.match((await run(s, [n])).problems[0], /it does not read as a fork witness/)
  // a fork that began inside period 103: a witness of period 104 serves only while the update held for 103 is signed before the fork
  const s2 = setup(t)
  const inside = 103 * 256 + 10
  const m = await s2.node({ updates: new Map([[100, update(100)], [101, update(101)], [102, update(102)], [103, update(103, { at: 40 })], [104, update(104)]]), gloasEpoch: inside, head: 104 * PERIOD + 50 })
  const make = async (call) => (call.period === 103 ? { ok: false, text: 'is from before Gloas: take --update-period 104' } : (writeFileSync(call.out, JSON.stringify(witnessOf(104, inside))), { ok: true, text: '' }))
  assert.equal((await run(s2, [m], { witness: make })).code, 0)
  m.updates.set(103, update(103, { signed: 512, at: 4000 })) // a better update of period 103, signed after the fork
  const b = await run(s2, [m], { all: true })
  assert.deepEqual([b.code, b.replaced, b.witness], [1, 1, 'NOT USABLE'])
  assert.match(b.problems[0], /the update held for sync period 103 is signed after the fork/)
})

// the script as a command, so that the exit code and LC_ARCHIVE_WITNESS_CMD are those cron sees
const command = (args, env = {}) =>
  new Promise((done) => execFile(process.execPath, [SCRIPT, ...args], { env: { ...process.env, ...env } }, (error, stdout, stderr) => done({ code: error ? error.code : 0, stdout, stderr })))

test('as a command: the exit code, the last line, and LC_ARCHIVE_WITNESS_CMD', async (t) => {
  const s = setup(t)
  const epoch = 103 * 256
  const n = await s.node({ periods: [100, 101, 102, 103], gloasEpoch: epoch, head: 103 * PERIOD + 50 })
  // stands in for fork-witness.mjs: notes its arguments, and writes the witness or fails as it is told
  const stub = join(s.scratch, 'stub.mjs')
  const calls = join(s.scratch, 'calls.txt')
  writeFileSync(
    stub,
    `import { appendFileSync, writeFileSync } from 'node:fs'
const args = process.argv.slice(2)
appendFileSync(${JSON.stringify(calls)}, JSON.stringify(args) + '\\n')
if (process.env.STUB_FAILS) { console.error('fork-witness: stub failure'); process.exit(1) }
writeFileSync(args[args.indexOf('--out') + 1], ${JSON.stringify(JSON.stringify(witnessOf(103, epoch)))}, { flag: 'wx' })
`,
  )
  const args = ['collect', '--beacon-url', n.url, '--dir', s.dir, '--pin', s.pin]
  const failed = await command(args, { LC_ARCHIVE_WITNESS_CMD: `${process.execPath} ${stub}`, STUB_FAILS: '1' })
  assert.equal(failed.code, 1)
  assert.match(failed.stderr, /FORK WITNESS MISSING/)
  assert.match(failed.stderr, /about 27 hours/)
  assert.match(failed.stderr, /fork-witness: stub failure/)
  assert.match(failed.stdout, /^lc-archive: bootstrap held, periods 100\.\.103 held, 4 newly stored, 0 replaced, witness: MISSING; 1 problem, above\n$/)

  const made = await command(args, { LC_ARCHIVE_WITNESS_CMD: JSON.stringify([process.execPath, stub]) })
  assert.equal(made.code, 0, made.stderr)
  assert.equal(made.stdout, 'lc-archive: bootstrap held, periods 100..103 held, 0 newly stored, 0 replaced, witness: held\n')
  const again = await command(args, { LC_ARCHIVE_WITNESS_CMD: JSON.stringify([process.execPath, stub]) })
  assert.equal(again.code, 0, again.stderr)
  const lines = readFileSync(calls, 'utf8').trim().split('\n').map((l) => JSON.parse(l))
  const expected = ['--update-period', '103', '--beacon-url', n.url, '--out', join(s.dir, 'fork-witness.json')]
  assert.deepEqual(lines, [expected, expected], 'run once when it failed, once when it made the file, and not when the file is held')

  // a gap, as cron sees it
  n.updates.delete(102)
  const s2 = setup(t)
  const gap = await command(['collect', '--beacon-url', n.url, '--dir', s2.dir, '--pin', s2.pin], { LC_ARCHIVE_WITNESS_CMD: JSON.stringify([process.execPath, stub]) })
  assert.equal(gap.code, 1)
  assert.match(gap.stderr, /lc-archive: sync period 102 is missing/)
  // no command at all, or a collect with no node: usage, exit 2
  assert.equal((await command([])).code, 2)
  assert.equal((await command(['collect', '--dir', s2.dir])).code, 2)
})

test('the script fork-witness.mjs still says what collect reads from it', () => {
  const source = readFileSync(join(HERE, 'fork-witness.mjs'), 'utf8')
  // the failure after which collect tries the next period
  assert.match(source, /is from before Gloas: take --update-period \$\{Number\(updatePeriod\) \+ 1\}/)
  for (const option of ["arg('update-period')", "arg('beacon-url')", "arg('out')"]) assert.ok(source.includes(option), option)
  // it never writes over a file: collect runs it only while there is none
  assert.match(source, /writeFileSync\(out, text, \{ flag: 'wx' \}\)/)
})

test('the packages a script imports and this machine lacks are named', (t) => {
  const s = setup(t)
  mkdirSync(join(s.scratch, 'tool', 'node_modules', '@scope', 'held'), { recursive: true })
  writeFileSync(join(s.scratch, 'tool', 'node_modules', '@scope', 'held', 'package.json'), '{}')
  const script = join(s.scratch, 'tool', 'script.mjs')
  writeFileSync(script, "import { a } from 'node:fs'\nimport { b } from '@scope/held'\nimport { c } from '@scope/absent/deep'\nimport d from 'absent'\nimport { e } from './local.mjs'\n")
  assert.deepEqual(missingPackages(script), ['@scope/absent', 'absent'])
  // fork-witness.mjs imports two packages; whether they are installed here is this machine's affair
  const real = missingPackages(join(HERE, 'fork-witness.mjs'))
  assert.ok(real.every((name) => ['@chainsafe/persistent-merkle-tree', '@lodestar/types'].includes(name)), real.join(' '))
})

test("the build's chain is read from the pin file and the program's source", (t) => {
  // the mainnet pin here: the anchor and the last version before Gloas as program/src/shared.rs has them
  const chain = chainOf(join(HERE, 'mainnet-pin.json'))
  const source = readFileSync(join(HERE, 'program', 'src', 'shared.rs'), 'utf8')
  const mainnet = source.slice(source.indexOf('#[cfg(feature = "mainnet")]\npub mod chain'))
  assert.ok(mainnet.includes(`pub const ANCHOR: B256 = b256!("${chain.anchor.slice(2)}");`))
  assert.ok(mainnet.includes(`pub const ANCHOR_SLOT: u64 = ${chain.anchorSlot.toLocaleString('en-US').replaceAll(',', '_')};`))
  assert.match(chain.beforeGloas, /^0x[0-9a-f]{8}$/)

  // a made-up source with two chains: the one the pin's features name is read, and a build that pins Gloas has no version to wait for
  const s = setup(t)
  mkdirSync(join(s.scratch, 'program', 'src'), { recursive: true })
  const module = (feature, anchor, slot, before, gloas) =>
    `#[cfg(feature = "${feature}")]\npub mod chain {\n    pub const ANCHOR: B256 = b256!("${anchor}");\n    pub const ANCHOR_SLOT: u64 = ${slot};\n    pub const BEFORE_GLOAS: [u8; 4] = [${before}];\n    pub const GLOAS: Option<Gloas> = ${gloas};\n    pub fn forks() -> Forks {\n    }\n}\n`
  writeFileSync(join(s.scratch, 'program', 'src', 'shared.rs'), module('sepolia', 'aa'.repeat(32), '11_734_464', '0x90, 0, 0, 0x75', 'Some(Gloas { epoch: 353024, version: [0x90, 0, 0, 0x76] })') + '\n' + module('mainnet', 'bb'.repeat(32), '15_926_592', '6, 0, 0, 0', 'None'))
  const pin = (features) => (writeFileSync(join(s.scratch, 'a-pin.json'), JSON.stringify({ features })), join(s.scratch, 'a-pin.json'))
  assert.deepEqual(chainOf(pin('--no-default-features --features mainnet')), { anchor: '0x' + 'bb'.repeat(32), anchorSlot: 15926592, beforeGloas: '0x06000000' })
  assert.deepEqual(chainOf(pin('--features sepolia')), { anchor: '0x' + 'aa'.repeat(32), anchorSlot: 11734464, beforeGloas: null })
  assert.throws(() => chainOf(pin('--no-default-features')), /names no chain/)
  assert.throws(() => chainOf(pin('--features holesky')), /has no chain module for holesky/)
})

// GET through the local server
const get = async (server, path, headers = {}) => {
  const r = await fetch(`http://127.0.0.1:${server.address().port}${path}`, { headers })
  return { status: r.status, type: r.headers.get('content-type'), text: await r.text(), headers: r.headers }
}

test('serve answers the bootstrap and the updates from the archive, fills what it lacks from the upstream, and passes the rest through', async (t) => {
  const s = setup(t)
  const source = await s.node({ periods: [100, 101, 102] })
  assert.equal((await run(s, [source])).code, 0)
  // the upstream: no longer has periods 100 and 101 nor the bootstrap; its update of 102 is another one; it has 103 to 105
  const up = await s.node({ updates: new Map([[102, update(102, { signed: 512 })], [103, update(103)], [104, update(104)], [105, update(105)]]), bootstrap: null })
  const server = await serve({ dir: s.dir, upstream: up.url + '/', port: 0, log: () => {} })
  s.closing({ close: () => new Promise((done) => (server.closeAllConnections(), server.close(done))) })
  assert.equal(server.address().address, '127.0.0.1')

  // as the host asks: from the anchor's period, 128 of them
  const all = await get(server, '/eth/v1/beacon/light_client/updates?start_period=100&count=128')
  assert.equal(all.status, 200)
  assert.match(all.type, /^application\/json/)
  const elements = JSON.parse(all.text)
  assert.deepEqual(elements.map((e) => describeUpdate(e).period), [100, 101, 102, 103, 104, 105])
  assert.deepEqual(elements.slice(0, 3), [100, 101, 102].map((p) => source.updates.get(p)), 'the archive answers for what it holds')
  assert.deepEqual(elements.slice(3), [103, 104, 105].map((p) => up.updates.get(p)), 'the upstream for the rest')
  assert.deepEqual(up.asked('/updates?'), ['GET /eth/v1/beacon/light_client/updates?start_period=103&count=125'])

  // all in the archive: the upstream is not asked
  up.hits.length = 0
  const two = await get(server, '/eth/v1/beacon/light_client/updates?start_period=100&count=2')
  assert.deepEqual(JSON.parse(two.text), [source.updates.get(100), source.updates.get(101)])
  assert.deepEqual(up.hits, [])

  // the bootstrap of the anchor: from the archive, the upstream not asked; in upper case too
  const boot = await get(server, `/eth/v1/beacon/light_client/bootstrap/${BOOT.anchor}`)
  assert.equal(boot.status, 200)
  assert.deepEqual(JSON.parse(boot.text), BOOT.element)
  assert.deepEqual(JSON.parse((await get(server, `/eth/v1/beacon/light_client/bootstrap/0x${BOOT.anchor.slice(2).toUpperCase()}`)).text), BOOT.element)
  assert.deepEqual(up.hits, [])
  // any other root goes to the upstream, whose answer comes back as it is
  const other = await get(server, `/eth/v1/beacon/light_client/bootstrap/0x${'11'.repeat(32)}`)
  assert.equal(other.status, 404)
  assert.deepEqual(JSON.parse(other.text), { code: 404, message: `NOT_FOUND: Block root 0x${'11'.repeat(32)} not found` })

  // every other path: the upstream's answer, status, type and bytes
  const finality = await get(server, '/eth/v1/beacon/light_client/finality_update')
  assert.equal(finality.status, 200)
  assert.equal(finality.text, JSON.stringify(up.finality))
  assert.equal(finality.headers.get('x-node'), 'made up')
  assert.deepEqual(JSON.parse((await get(server, '/eth/v1/config/fork_schedule')).text), { data: up.schedule })
  assert.equal((await get(server, '/eth/v1/node/nothing?x=1')).status, 404)
  assert.equal(up.hits.at(-1), 'GET /eth/v1/node/nothing?x=1')
  const posted = await fetch(`http://127.0.0.1:${server.address().port}/echo`, { method: 'POST', body: 'a body', headers: { accept: 'text/plain' } })
  assert.equal(posted.headers.get('content-type'), 'text/plain; charset=utf-8')
  assert.deepEqual(await posted.json(), { method: 'POST', body: 'a body', accept: 'text/plain' })

  // a request for updates the server cannot read as one goes to the upstream as it is
  up.hits.length = 0
  await get(server, '/eth/v1/beacon/light_client/updates?start_period=abc&count=1')
  assert.deepEqual(up.hits, ['GET /eth/v1/beacon/light_client/updates?start_period=abc&count=1'])
})

test('serve answers from the archive alone when the upstream has nothing newer, refuses, or is down', async (t) => {
  const s = setup(t)
  const source = await s.node({ periods: [100, 101, 102] })
  await run(s, [source])
  // an upstream that answers 400 past its newest period, as Lighthouse does, and has pruned everything the archive holds
  const up = await s.node({ periods: [], past: 400 })
  const server = await serve({ dir: s.dir, upstream: up.url, port: 0, log: () => {} })
  s.closing({ close: () => new Promise((done) => (server.closeAllConnections(), server.close(done))) })
  const held = await get(server, '/eth/v1/beacon/light_client/updates?start_period=100&count=128')
  assert.equal(held.status, 200)
  assert.deepEqual(JSON.parse(held.text), [100, 101, 102].map((p) => source.updates.get(p)))
  // nothing in the archive for the periods asked: the upstream's own answer
  const past = await get(server, '/eth/v1/beacon/light_client/updates?start_period=200&count=4')
  assert.equal(past.status, 400)
  assert.deepEqual(JSON.parse(past.text), { code: 400, message: 'BAD_REQUEST: Invalid sync committee period requested' })

  // the upstream is down: what the archive holds is still answered, the rest is a 502 in a beacon node's error shape
  await up.close()
  const alone = await get(server, '/eth/v1/beacon/light_client/updates?start_period=101&count=128')
  assert.deepEqual(JSON.parse(alone.text), [101, 102].map((p) => source.updates.get(p)))
  assert.equal((await get(server, `/eth/v1/beacon/light_client/bootstrap/${BOOT.anchor}`)).status, 200)
  const down = await get(server, '/eth/v1/beacon/light_client/finality_update')
  assert.equal(down.status, 502)
  assert.equal(JSON.parse(down.text).code, 502)
  assert.match(JSON.parse(down.text).message, /the upstream gave no answer/)
  assert.equal((await get(server, '/eth/v1/beacon/light_client/updates?start_period=300&count=1')).status, 502)
})
