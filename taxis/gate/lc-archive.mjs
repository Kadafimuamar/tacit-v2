#!/usr/bin/env node
// Keeps the light-client data a redemption through the gate reads and a beacon node will not give later, and serves
// it back to the redeemer's host.
//
// The host (`host/src/main.rs`, `build`) walks from the pinned anchor to the head. It asks a beacon node for the
// anchor's bootstrap, for the light-client update of every sync period from the anchor's on (128 a request), for the
// newest finality update and for the fork schedule; a build that pins no Gloas epoch also reads one fork witness
// (`fork-witness.mjs`). Beacon nodes prune old bootstraps and old periods' updates. And when Gloas begins with a sync
// period, the witness has to be signed inside that one period (about 27 hours), and the fork after Gloas overwrites
// the state field it proves. While any of it cannot be had, no lock under this gate can be opened. So:
//
//   collect: node lc-archive.mjs collect --beacon-url <beacon API with light-client endpoints> [--beacon-url <a second
//                                        node>] --dir <archive folder> [--pin <mainnet-pin.json>] [--all]
//   serve:   node lc-archive.mjs serve --dir <archive folder> --upstream <beacon API> [--port <n>]
//
// collect, from cron. A run that has nothing to do changes no file.
//   * The anchor is the build's. --pin (default: `mainnet-pin.json` here) names the build's chain (`features`), and
//     the anchor's root and slot and the last version before Gloas are read from that chain's module in
//     `program/src/shared.rs` beside the pin file, where the program has them. A pin file that holds `anchor_root`,
//     `anchor_slot` and `before_gloas_version` itself is read alone.
//   * `<dir>/bootstrap.json`: the bootstrap at the anchor root, fetched once. Its header must hash to the anchor root
//     and be at the anchor slot, and its committee branch must reach the header's state root.
//   * `<dir>/updates/<period>.json`: one update a sync period, the `{version, data}` element as the node serves it,
//     from the anchor's period to the newest the node has. A run asks from the period before the newest held on;
//     with --all, from the anchor's period again. An update is filed under the period of its attested slot, which
//     must be its signature slot's too. A stored update is replaced only by a better one: one with a finality branch
//     where the stored one has none, or else one that more of the committee signed. The replaced file is moved to
//     `<dir>/updates/replaced/<period>.<its sha256>.json`. Nothing is deleted.
//   * `<dir>/fork-witness.json`, for a build that pins no Gloas: once the node's fork schedule lists the fork that
//     follows the last version before Gloas and the chain is past its epoch, this runs
//     `node fork-witness.mjs --update-period <the period that fork began in> --beacon-url <url> --out <the file>`,
//     and the same for the next period when the script says the node's update of that period is from before the
//     fork. Until then every run looks for the packages that script needs (`npm ci` here), so that a machine that
//     could not make the witness says so long before it is due. LC_ARCHIVE_WITNESS_CMD names another command to run in
//     place of `node fork-witness.mjs` (words split at spaces, or a JSON array); it is given the same three options.
//   * `<dir>/manifest.json`: for every period the file's sha256, its attested slot and signature slot, how many of
//     the committee signed, whether the finality branch is non-zero, and the hash tree root of `next_sync_committee`.
//   * The last line printed says what is held. Exit 1, with a line that names the period, when:
//       - a period is missing between the anchor's and the newest held, or the newest held is more than one period
//         behind the chain;
//       - a node sends an element that is not of a period it was asked for, or whose two slots are of two periods;
//       - two nodes, or a node and the file held, name different next sync committees for a period;
//       - an update held is signed by less than two thirds of its committee (the walk stops at such an update);
//       - a file held does not read, or is not the one the manifest names;
//       - the witness is due and could not be made, or the one held is not one the walk can take.
//   No signature is checked here and, the bootstrap's committee branch aside, no Merkle branch: the program checks
//   all of them when it walks.
//
// serve: a beacon API on 127.0.0.1 for the host (`--consensus-rpc http://127.0.0.1:<port>`, port 5062 unless --port).
//   * `GET /eth/v1/beacon/light_client/bootstrap/<root>`: the archive's bootstrap when <root> is its header's root;
//   * `GET /eth/v1/beacon/light_client/updates?start_period=&count=`: the archive's files for the periods asked, and
//     the upstream's updates for the periods the archive lacks, in order;
//   * every other request goes to the upstream as it came, and its answer back as it came (the finality update, the
//     fork schedule, the rest).
//   The host's client (helios `HttpRpc`) sends no Accept header and reads JSON: the two answers above are JSON
//   whatever a client asks for. The witness is not served: give the host `--fork-witness <dir>/fork-witness.json`.
//
// Sends nothing but the requests.
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, renameSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

// Mainnet presets, as the gate program has them (`shared::S` is helios's `MainnetConsensusSpec` for every chain it is
// built for): 32 slots an epoch and 256 epochs a sync period, so 8192 slots a period, and 512 keys a committee.
const SLOTS_PER_EPOCH = 32
const EPOCHS_PER_PERIOD = 256
const SLOTS_PER_PERIOD = SLOTS_PER_EPOCH * EPOCHS_PER_PERIOD
const COMMITTEE_SIZE = 512
const MAX_UPDATES = 128 // the most a beacon node gives in one request, and what the host asks for
const NO_DATE = 2n ** 64n - 1n // the epoch a fork schedule gives a fork that has no date
const DEFAULT_PORT = 5062
const HERE = dirname(fileURLToPath(import.meta.url))
const WITNESS_SCRIPT = join(HERE, 'fork-witness.mjs')
const UPDATES = '/eth/v1/beacon/light_client/updates'
const BOOTSTRAP = '/eth/v1/beacon/light_client/bootstrap'

const period = (slot) => Math.floor(Number(slot) / SLOTS_PER_PERIOD)
const trim = (u) => u.replace(/\/+$/, '')
const sleep = (ms) => new Promise((done) => setTimeout(done, ms))
const sha256 = (text) => createHash('sha256').update(text).digest('hex')
const sha = (...parts) => parts.reduce((h, p) => h.update(p), createHash('sha256')).digest()
const hex = (b) => '0x' + Buffer.from(b).toString('hex')
const unhex = (s) => {
  if (typeof s !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(s)) throw new Error(`not a hex string: ${String(s).slice(0, 24)}`)
  return Buffer.from(s.slice(2), 'hex')
}
const slotOf = (s) => {
  if (!/^\d{1,15}$/.test(String(s))) throw new Error(`not a slot: ${String(s).slice(0, 24)}`)
  return Number(s)
}
const ZERO = Buffer.alloc(32)
const u64 = (n) => {
  const b = Buffer.alloc(32)
  b.writeBigUInt64LE(BigInt(n))
  return b
}

// SSZ by hand, with plain SHA-256: the root of a full tree of 32-byte leaves, of a beacon block header, of a sync
// committee, and a branch folded bottom up.
const merkle = (leaves) => {
  let layer = leaves
  while (layer.length > 1) {
    const up = []
    for (let i = 0; i < layer.length; i += 2) up.push(sha(layer[i], layer[i + 1]))
    layer = up
  }
  return layer[0]
}
const headerRoot = (h) =>
  merkle([u64(slotOf(h.slot)), u64(slotOf(h.proposer_index)), unhex(h.parent_root), unhex(h.state_root), unhex(h.body_root), ZERO, ZERO, ZERO])
const keyRoot = (k) => {
  const b = unhex(k)
  if (b.length !== 48) throw new Error('a committee key is not 48 bytes')
  return sha(b.subarray(0, 32), b.subarray(32), Buffer.alloc(16))
}
const committeeRoot = (c) => {
  if (!Array.isArray(c?.pubkeys) || c.pubkeys.length !== COMMITTEE_SIZE) throw new Error(`the sync committee has ${c?.pubkeys?.length ?? 'no'} keys, not ${COMMITTEE_SIZE}`)
  return hex(sha(merkle(c.pubkeys.map(keyRoot)), keyRoot(c.aggregate_pubkey)))
}
const fold = (leaf, branch, index) => {
  let [node, at] = [leaf, index]
  for (const sibling of branch) {
    node = at & 1 ? sha(sibling, node) : sha(node, sibling)
    at >>= 1
  }
  return node
}

/// The chain constants of the build a pin file names: the anchor's root and slot, and the last version before Gloas
/// (null for a build that pins Gloas itself: it takes no fork witness).
export function chainOf(pinFile) {
  const pin = JSON.parse(readFileSync(pinFile, 'utf8'))
  let chain
  if (pin.anchor_root !== undefined) {
    chain = { anchor: pin.anchor_root, anchorSlot: pin.anchor_slot, beforeGloas: pin.before_gloas_version ?? null }
  } else {
    const feature = /--features[= ]+(\w+)/.exec(pin.features ?? '')?.[1]
    if (!feature) throw new Error(`${pinFile} names no chain (no "--features <chain>" in "features") and holds no anchor_root`)
    const source = join(dirname(pinFile), 'program', 'src', 'shared.rs')
    const shared = readFileSync(source, 'utf8')
    const from = shared.indexOf(`#[cfg(feature = "${feature}")]\npub mod chain`)
    if (from < 0) throw new Error(`${source} has no chain module for ${feature}`)
    const module = shared.slice(from, shared.indexOf('\n}\n', from))
    const read = (re, what) => {
      const m = module.match(re)
      if (!m) throw new Error(`${source}: no ${feature} ${what}`)
      return m[1]
    }
    const before = read(/pub const BEFORE_GLOAS: \[u8; 4\] = \[([^\]]+)\];/, 'BEFORE_GLOAS').split(',').map((x) => Number(x.trim()))
    const pinsGloas = read(/pub const GLOAS: Option<Gloas> = (None|Some)\b/, 'GLOAS') === 'Some'
    chain = {
      anchor: '0x' + read(/pub const ANCHOR: B256 = b256!\("([0-9a-f]{64})"\);/, 'ANCHOR'),
      anchorSlot: Number(read(/pub const ANCHOR_SLOT: u64 = ([0-9_]+);/, 'ANCHOR_SLOT').replaceAll('_', '')),
      beforeGloas: pinsGloas ? null : hex(Uint8Array.from(before)),
    }
  }
  if (!/^0x[0-9a-f]{64}$/.test(chain.anchor)) throw new Error(`${pinFile}: the anchor root does not read as 32 bytes of lower-case hex`)
  if (!Number.isSafeInteger(chain.anchorSlot) || chain.anchorSlot < 0) throw new Error(`${pinFile}: the anchor slot does not read as a slot`)
  if (chain.beforeGloas !== null && !/^0x[0-9a-f]{8}$/.test(chain.beforeGloas)) throw new Error(`${pinFile}: the version before Gloas does not read as 4 bytes of lower-case hex`)
  return chain
}

/// What the manifest says of one update, read from the `{version, data}` element. Throws when it does not read as an
/// update, or when its attested slot and its signature slot are of two sync periods.
export function describeUpdate(element) {
  const d = element?.data
  if (!d?.attested_header?.beacon || !d.sync_aggregate || !Array.isArray(d.finality_branch)) throw new Error('not a {version, data} light-client update')
  const [attested, signature] = [slotOf(d.attested_header.beacon.slot), slotOf(d.signature_slot)]
  if (period(attested) !== period(signature)) {
    throw new Error(`its attested slot ${attested} is of sync period ${period(attested)} and its signature slot ${signature} of sync period ${period(signature)}`)
  }
  const bits = unhex(d.sync_aggregate.sync_committee_bits)
  let participants = 0
  for (const byte of bits) for (let x = byte; x; x >>= 1) participants += x & 1
  return {
    period: period(attested),
    attested_slot: attested,
    signature_slot: signature,
    participants,
    committee_size: bits.length * 8,
    finality_branch: d.finality_branch.some((h) => !unhex(h).equals(ZERO)),
    next_sync_committee_root: committeeRoot(d.next_sync_committee),
  }
}

/// Is update `a` better than `b`: it has a finality branch where `b` has none, or else more of the committee signed it.
export const better = (a, b) => (a.finality_branch !== b.finality_branch ? a.finality_branch : a.participants > b.participants)

/// The bootstrap of the anchor, checked: its header hashes to the anchor root and is at the anchor slot. For a build
/// that pins no Gloas the anchor is a header from before Gloas, whose state keeps the current sync committee at field
/// 22 (generalized index 54 up to Deneb, 86 from Electra: node 22 of depth 5 or 6), and the branch is folded up to
/// the header's state root. Returns the committee's root.
function checkBootstrap(element, chain) {
  const b = element?.data
  if (!b?.header?.beacon) throw new Error('not a {version, data} light-client bootstrap')
  const root = hex(headerRoot(b.header.beacon))
  if (root !== chain.anchor) throw new Error(`its header hashes to ${root}, not to the anchor root`)
  if (slotOf(b.header.beacon.slot) !== chain.anchorSlot) throw new Error(`its header is at slot ${b.header.beacon.slot}, not at the anchor slot ${chain.anchorSlot}`)
  const committee = committeeRoot(b.current_sync_committee)
  if (chain.beforeGloas !== null) {
    const branch = (b.current_sync_committee_branch ?? []).map(unhex)
    if (branch.length !== 5 && branch.length !== 6) throw new Error(`its committee branch has ${branch.length} hashes, not the 5 or 6 of a state from before Gloas`)
    if (!fold(unhex(committee), branch, 22).equals(unhex(b.header.beacon.state_root))) throw new Error("its committee branch does not reach the header's state root")
  }
  return committee
}

// One GET. A network error, a 429 and a 5xx are tried again after each of `waits`; any other answer is final.
// Returns the status (0: no answer), the body as JSON when it parses, and why it is not a good answer, if it is not.
async function ask(base, path, waits) {
  for (let i = 0; ; i++) {
    let r
    try {
      const res = await fetch(base + path, { headers: { accept: 'application/json', 'user-agent': 'lc-archive' }, signal: AbortSignal.timeout(60_000) })
      const text = await res.text()
      let body
      try {
        body = JSON.parse(text)
      } catch {}
      r = { status: res.status, body, why: res.ok ? (body === undefined ? 'the answer is not JSON' : '') : `HTTP ${res.status} ${text.slice(0, 160).trim()}` }
    } catch (e) {
      r = { status: 0, why: `no answer (${e.cause?.code ?? e.cause?.message ?? e.message})` }
    }
    if ((r.status > 0 && r.status < 500 && r.status !== 429) || i >= waits.length) return r
    await sleep(waits[i])
  }
}

// Every update `url` serves from sync period `from` on, by period. An element that is not an update of a period asked
// for, in order, is a problem and is left out.
async function served(url, from, waits, problem) {
  const got = new Map()
  let start = from
  // 64 requests of 128 periods: more than twenty years
  for (let request = 0; request < 64; request++) {
    const r = await ask(url, `${UPDATES}?start_period=${start}&count=${MAX_UPDATES}`, waits)
    // past its newest period a node answers `[]` (Lodestar) or 400 (Lighthouse)
    if (r.status === 400 && request > 0) break
    if (r.status !== 200 || !Array.isArray(r.body)) {
      problem(`${url} gave no updates from sync period ${start} on: ${r.why || 'the answer is not a list'}`)
      break
    }
    let last = start - 1
    for (const element of r.body) {
      let d
      try {
        d = describeUpdate(element)
      } catch (e) {
        problem(`${url}, asked for sync periods ${start} on, sent after period ${last} an element that is no update of one period: ${e.message}`)
        continue
      }
      if (d.period <= last || d.period >= start + MAX_UPDATES) {
        problem(`${url}, asked for sync periods ${start} on, sent after period ${last} an update of sync period ${d.period}: it is not stored`)
        continue
      }
      const text = JSON.stringify(element) + '\n'
      got.set(d.period, { ...d, sha256: sha256(text), text })
      last = d.period
    }
    if (last < start) break
    start = last + 1
  }
  return got
}

/// The packages `script` imports that are not installed where Node would look for them from it.
export function missingPackages(script) {
  const names = [...readFileSync(script, 'utf8').matchAll(/^import .* from '([^'.][^']*)'$/gm)]
    .map((m) => m[1])
    .filter((spec) => !spec.startsWith('node:'))
    .map((spec) => spec.split('/').slice(0, spec.startsWith('@') ? 2 : 1).join('/'))
  return [...new Set(names)].filter((name) => {
    for (let d = dirname(resolve(script)); ; d = dirname(d)) {
      if (existsSync(join(d, 'node_modules', name, 'package.json'))) return false
      if (dirname(d) === d) return true
    }
  })
}

// The command that makes the witness: `node fork-witness.mjs`, or the words of LC_ARCHIVE_WITNESS_CMD.
function witnessCommand(env) {
  const named = env.LC_ARCHIVE_WITNESS_CMD?.trim()
  if (!named) return { words: [process.execPath, WITNESS_SCRIPT], ours: true }
  return { words: named.startsWith('[') ? JSON.parse(named) : named.split(/\s+/), ours: false }
}
const spawnWitness = (words) => async ({ period: p, beaconUrl, out }) => {
  const r = spawnSync(words[0], [...words.slice(1), '--update-period', String(p), '--beacon-url', beaconUrl, '--out', out], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 10 * 60_000,
  })
  return { ok: r.status === 0, text: `${r.stdout ?? ''}${r.stderr ?? ''}${r.error ? `${r.error.message}\n` : ''}` }
}

// The fork a node's schedule lists as following the last version before Gloas, when it has a date: as the host reads
// it (`node_schedule`).
function gloasIn(schedule, beforeGloas) {
  for (const f of Array.isArray(schedule) ? schedule : []) {
    const [previous, current] = [String(f.previous_version).toLowerCase(), String(f.current_version).toLowerCase()]
    if (previous !== beforeGloas || current === beforeGloas || !/^\d+$/.test(String(f.epoch))) continue
    if (BigInt(f.epoch) !== NO_DATE && BigInt(f.epoch) <= BigInt(Number.MAX_SAFE_INTEGER)) return { epoch: Number(f.epoch), version: current }
  }
  return null
}

// What is wrong with the witness file held, if anything: it must read as `fork-witness.mjs` writes it, name the fork
// the schedule lists, and be signed in a period whose committee a walk from the anchor holds where it meets Gloas
// (the top of `fork-witness.mjs`): the period the fork began in, or the one after it when the fork began inside a
// period and the update the walk has of that period is signed before the fork.
function witnessFault(file, gloas, held) {
  let w
  try {
    w = JSON.parse(readFileSync(file, 'utf8'))
    slotOf(w.update.attested_header.beacon.slot)
    slotOf(w.update.signature_slot)
    if (!w.update.sync_aggregate || !/^\d+$/.test(String(w.epoch)) || !/^0x[0-9a-fA-F]{8}$/.test(w.version) || !Array.isArray(w.branch) || w.branch.length !== 5) throw new Error('a part is missing')
    w.branch.forEach(unhex)
  } catch (e) {
    return `it does not read as a fork witness (${e.message})`
  }
  if (!gloas) return null
  if (Number(w.epoch) !== gloas.epoch || w.version.toLowerCase() !== gloas.version) {
    return `it names epoch ${w.epoch} and version ${w.version}, the node's fork schedule epoch ${gloas.epoch} and version ${gloas.version}`
  }
  const began = Math.floor(gloas.epoch / EPOCHS_PER_PERIOD)
  const last = gloas.epoch % EPOCHS_PER_PERIOD === 0 ? began : began + 1
  const signedIn = period(w.update.signature_slot)
  if (signedIn < began || signedIn > last) {
    return `it is signed in sync period ${signedIn}, and a walk from the anchor holds the committees of periods ${began - 1} to ${last} at most where it meets the fork`
  }
  const update = held.get(began)
  if (signedIn === began + 1 && update && !update.fault && update.signature_slot > gloas.epoch * SLOTS_PER_EPOCH) {
    return `it is signed in sync period ${signedIn}, and the update held for sync period ${began} is signed after the fork: a walk that takes that update holds no committee of period ${signedIn} where it meets the fork (an earlier update of period ${began} may be in updates/replaced)`
  }
  return null
}

/// One run of `collect`. Returns `{ code, summary, problems, newly, replaced, witness }`; every other line goes to
/// `log`. `witness`, when given, is called in place of the witness command with `{ period, beaconUrl, out }` and
/// answers `{ ok, text }`.
export async function collect({ beaconUrls, dir, pin = join(HERE, 'mainnet-pin.json'), all = false, witness, env = process.env, retryWaits = [1000, 3000], log = (s) => console.error(s) }) {
  const urls = beaconUrls.map(trim)
  const root = resolve(dir)
  const problems = []
  const problem = (s) => {
    problems.push(s)
    log(`lc-archive: ${s}`)
  }
  const chain = chainOf(pin)
  const first = period(chain.anchorSlot)
  const updatesDir = join(root, 'updates')
  mkdirSync(updatesDir, { recursive: true })
  const store = (file, text) => {
    writeFileSync(`${file}.tmp-${process.pid}`, text)
    renameSync(`${file}.tmp-${process.pid}`, file)
  }
  const moveAside = (p, sum) => {
    mkdirSync(join(updatesDir, 'replaced'), { recursive: true })
    renameSync(join(updatesDir, `${p}.json`), join(updatesDir, 'replaced', `${p}.${sum}.json`))
  }
  const manifestFile = join(root, 'manifest.json')
  let recorded = {}
  if (existsSync(manifestFile)) {
    try {
      recorded = JSON.parse(readFileSync(manifestFile, 'utf8'))
    } catch (e) {
      problem(`manifest.json does not read (${e.message}): it is written again from the files held`)
    }
  }

  // 1. what is held. A file that does not read, or is filed under another period than its own, counts as not held:
  //    it is moved aside when a node serves that period.
  const held = new Map()
  for (const name of readdirSync(updatesDir)) {
    const p = Number(/^(\d+)\.json$/.exec(name)?.[1] ?? NaN)
    if (Number.isNaN(p)) continue
    const text = readFileSync(join(updatesDir, name), 'utf8')
    const sum = sha256(text)
    const was = recorded.updates?.[p]?.sha256
    try {
      const d = describeUpdate(JSON.parse(text))
      if (d.period !== p) throw new Error(`it is an update of sync period ${d.period}`)
      held.set(p, { ...d, sha256: sum })
      // a replacement the run before did not get to record has left the file the manifest names in updates/replaced
      if (was && was !== sum && !existsSync(join(updatesDir, 'replaced', `${p}.${was}.json`))) {
        problem(`updates/${name} (sync period ${p}) is not the file the manifest names: its sha256 is ${sum}, the manifest has ${was}`)
      }
    } catch (e) {
      held.set(p, { sha256: sum, fault: e.message })
      problem(`updates/${name} (sync period ${p}) does not read as that period's update: ${e.message}`)
    }
  }

  // 2. the bootstrap, once
  const bootstrapFile = join(root, 'bootstrap.json')
  let bootstrap = null
  if (existsSync(bootstrapFile)) {
    const text = readFileSync(bootstrapFile, 'utf8')
    try {
      bootstrap = { sha256: sha256(text), current_sync_committee_root: checkBootstrap(JSON.parse(text), chain) }
      const was = recorded.bootstrap?.sha256
      if (was && was !== bootstrap.sha256) problem(`bootstrap.json is not the file the manifest names: its sha256 is ${bootstrap.sha256}, the manifest has ${was}`)
    } catch (e) {
      problem(`bootstrap.json is not the bootstrap of the anchor ${chain.anchor}: ${e.message}. It is left as it is: move it away to fetch it again`)
    }
  } else {
    const good = []
    for (const url of urls) {
      const r = await ask(url, `${BOOTSTRAP}/${chain.anchor}`, retryWaits)
      if (r.status !== 200 || !r.body) {
        log(`lc-archive: ${url} serves no bootstrap of the anchor: ${r.why}`)
        continue
      }
      try {
        const text = JSON.stringify(r.body) + '\n'
        good.push({ url, text, sha256: sha256(text), current_sync_committee_root: checkBootstrap(r.body, chain) })
      } catch (e) {
        problem(`${url} sent, for the anchor ${chain.anchor}, a bootstrap that is not the anchor's: ${e.message}`)
      }
    }
    if (good.some((g) => g.current_sync_committee_root !== good[0].current_sync_committee_root)) {
      problem(`the nodes disagree on the anchor's sync committee (${good.map((g) => `${g.current_sync_committee_root} at ${g.url}`).join(', ')}): no bootstrap is stored`)
    } else if (good.length) {
      store(bootstrapFile, good[0].text)
      bootstrap = { sha256: good[0].sha256, current_sync_committee_root: good[0].current_sync_committee_root }
      log(`lc-archive: stored the bootstrap of the anchor ${chain.anchor} (slot ${chain.anchorSlot}, sync period ${first})`)
    } else {
      problem(`no bootstrap of the anchor ${chain.anchor} is held, and none was had from ${urls.join(' or ')}`)
    }
  }

  // 3. the updates: from the period before the newest held (a node's best update of a period can change until that
  //    period is over, so the newest held is asked for again, and one more before it), or from the first one missing
  //    if that is earlier
  const sound = () => [...held].filter(([p, u]) => p >= first && !u.fault).map(([p]) => p).sort((a, b) => a - b)
  const missingIn = (periods) => {
    const have = new Set(periods)
    const out = []
    for (let p = first; p <= (periods.at(-1) ?? first - 1); p++) if (!have.has(p)) out.push(p)
    return out
  }
  let from = first
  if (!all && sound().length) from = Math.max(first, Math.min(missingIn(sound())[0] ?? Infinity, sound().at(-1) - 1))
  const runs = []
  for (const url of urls) runs.push(await served(url, from, retryWaits, problem))
  let [newly, replaced] = [0, 0]
  for (const p of [...new Set(runs.flatMap((run) => [...run.keys()]))].sort((a, b) => a - b)) {
    const offered = runs.map((run, i) => ({ ...run.get(p), url: urls[i] })).filter((u) => u.text)
    if (offered.some((u) => u.next_sync_committee_root !== offered[0].next_sync_committee_root)) {
      problem(`the nodes disagree on the next sync committee of sync period ${p} (${offered.map((u) => `${u.next_sync_committee_root} at ${u.url}`).join(', ')}): nothing is stored for it`)
      continue
    }
    const { text, url: _, ...best } = offered.reduce((a, b) => (better(b, a) ? b : a))
    const have = held.get(p)
    if (have && !have.fault) {
      if (have.sha256 === best.sha256) continue
      if (have.next_sync_committee_root !== best.next_sync_committee_root) {
        problem(`the update held for sync period ${p} names the next sync committee ${have.next_sync_committee_root}, the node's ${best.next_sync_committee_root}: the one held is kept`)
        continue
      }
      if (!better(best, have)) continue
    }
    if (have) {
      moveAside(p, have.sha256)
      replaced++
      log(`lc-archive: sync period ${p}: replaced (${have.fault ? 'the file held did not read' : `finality branch ${have.finality_branch ? 'yes' : 'no'}, ${have.participants} signed`} -> finality branch ${best.finality_branch ? 'yes' : 'no'}, ${best.participants} signed); the old file is in updates/replaced`)
    } else {
      newly++
    }
    store(join(updatesDir, `${p}.json`), text)
    held.set(p, best)
  }

  // 4. the run of periods: none missing from the anchor's on, each signed by two thirds, the newest near the chain
  const periods = sound()
  const missing = missingIn(periods)
  if (!periods.length) {
    problem(`no update is held: sync period ${first}, the anchor's, is missing, and the walk starts there`)
  } else if (missing.length) {
    problem(`sync period ${missing[0]} is missing${missing.length > 1 ? ` (and ${missing.length - 1} more, up to ${missing.at(-1)})` : ''}: the periods held do not run without a gap from ${first} to ${periods.at(-1)}`)
  }
  for (const p of periods) {
    const u = held.get(p)
    if (u.participants * 3 < u.committee_size * 2) {
      problem(`the update held for sync period ${p} is signed by ${u.participants} of ${u.committee_size}, less than two thirds: the walk stops at it. Ask another node for that period (--beacon-url, with --all)`)
    }
  }
  let head = null
  for (const url of urls) {
    const r = await ask(url, '/eth/v1/beacon/headers/head', retryWaits)
    const slot = r.body?.data?.header?.message?.slot
    if (r.status === 200 && /^\d+$/.test(String(slot))) head = Math.max(head ?? 0, Number(slot))
    else log(`lc-archive: ${url} gave no head: ${r.why || 'no slot in the answer'}`)
  }
  if (head === null) {
    problem(`no node gave the chain's head: whether the periods held reach it, and whether a fork has begun, is not known`)
  } else if (periods.length && periods.at(-1) < period(head) - 1) {
    problem(`sync period ${periods.at(-1) + 1} is missing: the chain is in sync period ${period(head)} and the newest period held is ${periods.at(-1)}`)
  }

  // 5. the fork witness
  const witnessFile = join(root, 'fork-witness.json')
  let state = 'not needed'
  if (chain.beforeGloas !== null) {
    const listed = []
    for (const url of urls) {
      const r = await ask(url, '/eth/v1/config/fork_schedule', retryWaits)
      if (r.status === 200 && Array.isArray(r.body?.data)) listed.push({ url, gloas: gloasIn(r.body.data, chain.beforeGloas) })
      else log(`lc-archive: ${url} gave no fork schedule: ${r.why || 'no list in the answer'}`)
    }
    const dated = listed.filter((l) => l.gloas)
    const gloas = dated[0]?.gloas ?? null
    if (dated.some((l) => l.gloas.epoch !== gloas.epoch || l.gloas.version !== gloas.version)) {
      problem(`the nodes disagree on the fork after version ${chain.beforeGloas}: ${dated.map((l) => `epoch ${l.gloas.epoch} version ${l.gloas.version} at ${l.url}`).join(', ')}`)
    }
    const command = witnessCommand(env)
    const due = gloas !== null && head !== null && gloas.epoch * SLOTS_PER_EPOCH <= head
    if (!existsSync(witnessFile) && due) {
      // P is the period the fork began in. The script refuses a node's update of P that is from before the fork
      // (a fork that began inside P) and names P + 1: that one is tried only then.
      const began = Math.floor(gloas.epoch / EPOCHS_PER_PERIOD)
      const run = witness ?? spawnWitness(command.words)
      const tried = []
      let next = false
      for (const p of [began, began + 1]) {
        if (existsSync(witnessFile) || (p > began && !next)) break
        for (const url of urls) {
          const r = await run({ period: p, beaconUrl: url, out: witnessFile })
          if (r.ok && existsSync(witnessFile)) {
            log(`lc-archive: made the fork witness from ${url}'s update of sync period ${p}: fork-witness.json`)
            break
          }
          tried.push(`--update-period ${p} --beacon-url ${url}:\n${(r.text || (r.ok ? 'the command ended well and wrote no file' : 'the command failed and said nothing')).trim().replace(/^/gm, '      ')}`)
          if (/is from before Gloas/.test(r.text)) next = true
        }
      }
      if (!existsSync(witnessFile)) {
        const end = (began + 1) * SLOTS_PER_PERIOD
        const left = head < end ? `the chain is at slot ${head}, ${end - head} slots before that period ends` : `that period ended at slot ${end} and the chain is at slot ${head}: only a node that still serves that period's update, or a state of that period, makes it now`
        problem(
          `FORK WITNESS MISSING. The fork after version ${chain.beforeGloas} began at epoch ${gloas.epoch} (slot ${gloas.epoch * SLOTS_PER_EPOCH}, sync period ${began}) and no witness of it is held. ` +
            `When a fork begins with a sync period its witness must be signed inside that one period, about 27 hours; ${left}. Without the witness no lock under this gate opens from then on.\n` +
            `    tried:\n    ${tried.join('\n    ')}\n` +
            `    by hand: node ${WITNESS_SCRIPT} --update-period ${began} --beacon-url <another node> --out ${witnessFile}, or from a state (--state-url: the top of fork-witness.mjs)`,
        )
      }
    }
    if (existsSync(witnessFile)) {
      const fault = witnessFault(witnessFile, gloas, held)
      state = fault ? 'NOT USABLE' : 'held'
      if (fault) problem(`fork-witness.json is held, but ${fault}. It is left as it is: move it away to make it again`)
    } else {
      state = due ? 'MISSING' : 'not yet due'
      const lacking = !due && !witness && command.ours ? missingPackages(WITNESS_SCRIPT) : []
      if (lacking.length) {
        problem(`fork-witness.mjs cannot run on this machine: ${lacking.join(' and ')} ${lacking.length > 1 ? 'are' : 'is'} not installed (run \`npm ci\` in ${HERE}). When the fork begins, its witness may have to be made within about 27 hours`)
      }
    }
  }

  // 6. the manifest, written from the files held, and only when it changes
  const witnessText = existsSync(witnessFile) ? readFileSync(witnessFile, 'utf8') : null
  const described = (() => {
    try {
      const w = JSON.parse(witnessText)
      return { epoch: Number(w.epoch), version: w.version, signature_slot: Number(w.update.signature_slot) }
    } catch {
      return {}
    }
  })()
  const manifest = {
    what: "light-client data a redemption through the gate reads: the bootstrap of the anchor, one update a sync period from the anchor's on, and the fork witness; lc-archive.mjs collect writes this file from the others",
    anchor: chain.anchor,
    anchor_slot: chain.anchorSlot,
    anchor_period: first,
    slots_per_period: SLOTS_PER_PERIOD,
    bootstrap: bootstrap && { file: 'bootstrap.json', ...bootstrap },
    fork_witness: witnessText === null ? null : { file: 'fork-witness.json', sha256: sha256(witnessText), ...described },
    updates: Object.fromEntries(periods.map((p) => [p, (({ period: _, sha256: sum, ...d }) => ({ file: `updates/${p}.json`, sha256: sum, ...d }))(held.get(p))])),
  }
  const manifestText = JSON.stringify(manifest, null, 1) + '\n'
  if (!existsSync(manifestFile) || readFileSync(manifestFile, 'utf8') !== manifestText) store(manifestFile, manifestText)

  const range = periods.length ? `periods ${periods[0]}..${periods.at(-1)} held${missing.length ? ` (${missing.length} missing)` : ''}` : 'no period held'
  const summary = `lc-archive: bootstrap ${bootstrap ? 'held' : 'MISSING'}, ${range}, ${newly} newly stored, ${replaced} replaced, witness: ${state}${problems.length ? `; ${problems.length} problem${problems.length > 1 ? 's' : ''}, above` : ''}`
  return { code: problems.length ? 1 : 0, summary, problems, newly, replaced, witness: state }
}

// what is not passed on to the upstream, nor back from it: the connection's own headers, and the body's length and
// encoding, which `fetch` settles again on each side
const OWN = new Set(['host', 'connection', 'keep-alive', 'transfer-encoding', 'content-length', 'content-encoding', 'accept-encoding', 'upgrade', 'te', 'trailer', 'proxy-authorization', 'proxy-authenticate'])

/// The local beacon API over an archive folder and an upstream node. Resolves to the listening `http.Server`
/// (`port` 0: any free port).
export async function serve({ dir, upstream, port = DEFAULT_PORT, log = (s) => console.error(s) }) {
  const root = resolve(dir)
  const up = trim(upstream)
  // the upstream is given less time than the host's client waits for an answer (helios: 30 seconds)
  const upstreamGet = (path) => fetch(up + path, { headers: { accept: 'application/json', 'user-agent': 'lc-archive' }, signal: AbortSignal.timeout(25_000) })
  const send = (res, status, body, type = 'application/json') => {
    const bytes = Buffer.from(body)
    res.writeHead(status, { 'content-type': type, 'content-length': bytes.length })
    res.end(bytes)
  }

  // the archive's bootstrap, when `asked` is the root of its header
  const heldBootstrap = (asked) => {
    try {
      const text = readFileSync(join(root, 'bootstrap.json'), 'utf8')
      return hex(headerRoot(JSON.parse(text).data.header.beacon)) === asked ? text : null
    } catch {
      return null
    }
  }

  // the archive's update of each period asked for; the upstream's for the periods the archive lacks
  const updates = async (res, start, count) => {
    const end = start + Math.min(count, MAX_UPDATES)
    const texts = new Map()
    for (let p = start; p < end; p++) {
      const file = join(root, 'updates', `${p}.json`)
      if (!existsSync(file)) continue
      try {
        const text = readFileSync(file, 'utf8').trim()
        if (period(JSON.parse(text).data.attested_header.beacon.slot) !== p) throw new Error('it is of another period')
        texts.set(p, text)
      } catch (e) {
        log(`lc-archive: updates/${p}.json is left out: ${e.message}`)
      }
    }
    const kept = texts.size
    const lacking = []
    for (let p = start; p < end; p++) if (!texts.has(p)) lacking.push(p)
    if (lacking.length) {
      const [lo, hi] = [lacking[0], lacking.at(-1)]
      let failed
      try {
        const r = await upstreamGet(`${UPDATES}?start_period=${lo}&count=${hi - lo + 1}`)
        const text = await r.text()
        if (r.ok) {
          for (const element of JSON.parse(text)) {
            const p = period(element?.data?.attested_header?.beacon?.slot)
            if (lacking.includes(p) && !texts.has(p)) texts.set(p, JSON.stringify(element))
          }
        } else {
          // past its newest period a node answers 400 or `[]`: with nothing in the archive either, its answer is passed on
          if (!kept) return send(res, r.status, text, r.headers.get('content-type') ?? 'application/json')
          failed = `HTTP ${r.status}`
        }
      } catch (e) {
        if (!kept) throw e
        failed = e.cause?.code ?? e.message
      }
      if (failed) log(`lc-archive: the upstream gave nothing for sync periods ${lo} to ${hi} (${failed}): answering from the archive alone`)
    }
    const body = `[${[...texts].sort((a, b) => a[0] - b[0]).map(([, text]) => text).join(',')}]`
    log(`lc-archive: updates from ${start}, count ${count}: ${kept} from the archive, ${texts.size - kept} from the upstream`)
    send(res, 200, body)
  }

  // any other request, to the upstream as it came, and its answer back as it came
  const pass = async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    const headers = Object.fromEntries(Object.entries(req.headers).filter(([k]) => !OWN.has(k)))
    headers['user-agent'] ??= 'lc-archive'
    const bodied = req.method !== 'GET' && req.method !== 'HEAD'
    const r = await fetch(up + req.url, { method: req.method, headers, body: bodied ? Buffer.concat(chunks) : undefined, redirect: 'manual', signal: AbortSignal.timeout(25_000) })
    const bytes = Buffer.from(await r.arrayBuffer())
    const back = {}
    r.headers.forEach((v, k) => {
      if (!OWN.has(k)) back[k] = v
    })
    res.writeHead(r.status, { ...back, 'content-length': bytes.length })
    res.end(req.method === 'HEAD' ? undefined : bytes)
  }

  const answer = async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1')
    const path = url.pathname.replace(/\/+$/, '')
    if (req.method === 'GET' && path.startsWith(`${BOOTSTRAP}/`)) {
      const text = heldBootstrap(path.slice(BOOTSTRAP.length + 1).toLowerCase())
      if (text) {
        log(`lc-archive: bootstrap ${path.slice(BOOTSTRAP.length + 1)}: from the archive`)
        return send(res, 200, text)
      }
    }
    if (req.method === 'GET' && path === UPDATES) {
      const [start, count] = ['start_period', 'count'].map((k) => url.searchParams.get(k) ?? '')
      if (/^\d{1,9}$/.test(start) && /^\d{1,9}$/.test(count) && Number(count) > 0) return updates(res, Number(start), Number(count))
    }
    return pass(req, res)
  }

  const server = http.createServer((req, res) => {
    answer(req, res).catch((e) => {
      const why = `lc-archive: ${req.method} ${req.url}: the upstream gave no answer (${e.cause?.code ?? e.message})`
      log(why)
      // the shape a beacon node gives an error, which the host's client prints
      if (res.headersSent) res.destroy()
      else send(res, 502, JSON.stringify({ code: 502, message: why }))
    })
  })
  await new Promise((done, fail) => {
    server.once('error', fail)
    server.listen(port, '127.0.0.1', done)
  })
  return server
}

const USAGE =
  'usage: node lc-archive.mjs collect --beacon-url <url> [--beacon-url <second url>] --dir <archive folder> [--pin <mainnet-pin.json>] [--all]\n' +
  '       node lc-archive.mjs serve --dir <archive folder> --upstream <beacon url> [--port <n>]'

async function main([command, ...args]) {
  const every = (name) => args.flatMap((a, i) => (a === `--${name}` && args[i + 1] !== undefined ? [args[i + 1]] : []))
  const one = (name) => every(name)[0]
  const usage = () => {
    console.error(USAGE)
    process.exit(2)
  }
  if (command === 'collect') {
    const [beaconUrls, dir] = [every('beacon-url'), one('dir')]
    if (!beaconUrls.length || beaconUrls.length > 2 || !dir) usage()
    try {
      const r = await collect({ beaconUrls, dir, pin: one('pin'), all: args.includes('--all') })
      console.log(r.summary)
      process.exitCode = r.code
    } catch (e) {
      console.log(`lc-archive: stopped: ${e.message}`)
      process.exitCode = 1
    }
  } else if (command === 'serve') {
    const [dir, upstream, port] = [one('dir'), one('upstream'), one('port') ?? String(DEFAULT_PORT)]
    if (!dir || !upstream || !/^\d{1,5}$/.test(port)) usage()
    const server = await serve({ dir, upstream, port: Number(port) })
    const held = existsSync(join(dir, 'updates')) ? readdirSync(join(dir, 'updates')).flatMap((n) => (/^\d+\.json$/.test(n) ? [parseInt(n, 10)] : [])).sort((a, b) => a - b) : []
    const witness = join(resolve(dir), 'fork-witness.json')
    console.error(
      `lc-archive: http://127.0.0.1:${server.address().port} serves ${resolve(dir)} (bootstrap ${existsSync(join(dir, 'bootstrap.json')) ? 'held' : 'not held'}, ` +
        `${held.length ? `${held.length} periods, ${held[0]} to ${held.at(-1)}` : 'no period'}) over ${trim(upstream)}\n` +
        `  the host: --consensus-rpc http://127.0.0.1:${server.address().port}${existsSync(witness) ? ` --fork-witness ${witness}` : ''}`,
    )
  } else {
    usage()
  }
}

// run as a command, not when another module imports it
const asCommand = (() => {
  try {
    return realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)
  } catch {
    return false
  }
})()
if (asCommand) await main(process.argv.slice(2))
