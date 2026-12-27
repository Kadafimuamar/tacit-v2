#!/usr/bin/env node
// The fork witness a gate build that pins no Gloas epoch reads once Gloas is live (`program/src/shared.rs`,
// `ForkWitness`; the host's `--fork-witness <file>`): one header the sync committee signed, and the branch of `fork`
// in that header's state. Made from public data, by anyone; the program checks all of it.
//
//   npm ci                          (once, here: the exact versions of package-lock.json)
//
//   from a state:   node fork-witness.mjs --state-url <beacon API that serves a state> [--state-id finalized]
//                                         [--beacon-url <beacon API with light-client and block endpoints>] [--out <file>]
//   from an update: node fork-witness.mjs --update-period <sync period> --beacon-url <beacon API with light-client
//                                         endpoints> [--out <file>]
//
// Which one: a walk takes a witness only when its signature is by a committee the walk holds where it first meets
// Gloas, that of the sync period of its last update before Gloas or of the period after it. So for a walk from an
// anchor before Gloas the witness's header must be of the sync period Gloas began in (the script says which).
//   * From a state: while the chain is still in that period (about 27 hours), `--state-id finalized` at a
//     checkpoint-sync endpoint serves; afterwards the state must be an old one (`--state-id <a slot of that period
//     that has a block>`), which few public nodes give.
//   * From an update: with no state at all, for as long as the node still serves the light-client update of that
//     period. Nodes do not all keep old periods: make the witness soon after Gloas begins and keep the file.
//     `--update-period <the period Gloas began in>` takes the node's best update of that period. The update must
//     carry its finality branch. A node that did not have the finalized block when it made the update sends a zero
//     one: the script then stops and says so, and only a state serves (`--state-url`). When Gloas began inside a
//     period and the node's update of that period is from before it, the script says so: take the next period, which
//     is then the one after the walk's last update before Gloas.
//
// From a state, with X the block whose post-state the state endpoint serves:
//   1. reads the state as a Gloas `BeaconState` (Lodestar's SSZ types) and hashes it; X is the state's latest block
//      header with that root as its state root, and the beacon node must know X by that root with that state root;
//   2. `attested_header` is the header of X's light-client bootstrap, checked to be X;
//   3. `sync_aggregate` and `signature_slot` are those of the first block after X, whose parent must be X: its
//      committee signed X's root;
//   4. `epoch` and `version` are the state's `fork.epoch` and `fork.current_version`, and `branch` is the Merkle
//      branch of `fork` in the state, as Lodestar gives it.
//
// From an update, with X the update's attested header:
//   1. `attested_header`, `sync_aggregate` and `signature_slot` are the update's own;
//   2. `epoch` and `version` are those of the fork the node's schedule has in force at X;
//   3. `branch` is put together from what is public about X's state: the root of its latest block header (X's own
//      header, its state root still zero), the chain's genesis validators root and X's slot, and the three nodes the
//      update's finality branch shares with it (the root over every field after the first five, the genesis time, the
//      active-fields node). Nothing of it is taken on trust: it must reach X's state root.
//
// Either way two thirds of the committee must have signed, as the program asks; the place Lodestar gives `fork` in a
// Gloas state must be generalized index 42 (node 10 of depth 5, `taxis_gate_core::FORK_INDEX`); and the branch is
// folded again here with plain SHA-256, apart from Lodestar, up to the state root the committee signed for.
//
// Writes `{"update": {"attested_header", "sync_aggregate", "signature_slot"}, "epoch", "version", "branch"}` to --out
// or stdout, and what it found to stderr. Sends nothing but the requests.
import { createHash } from 'node:crypto'
import { writeFileSync } from 'node:fs'
import { Tree } from '@chainsafe/persistent-merkle-tree'
import { ssz } from '@lodestar/types'

const FORK_GINDEX = 42n // node 10 of depth 5
const FORK_DEPTH = 5

const args = process.argv.slice(2)
const arg = (name) => {
  const i = args.indexOf(`--${name}`)
  return i < 0 ? undefined : args[i + 1]
}
const trim = (u) => u?.replace(/\/+$/, '')
const stateUrl = trim(arg('state-url'))
const updatePeriod = arg('update-period')
const beaconUrl = trim(arg('beacon-url')) ?? stateUrl
if ((!stateUrl && updatePeriod === undefined) || (stateUrl && updatePeriod !== undefined) || !beaconUrl) {
  console.error(
    'usage: node fork-witness.mjs --state-url <url> [--state-id finalized] [--beacon-url <url>] [--out <file>]\n' +
      '       node fork-witness.mjs --update-period <sync period> --beacon-url <url> [--out <file>]',
  )
  process.exit(2)
}
const stateId = arg('state-id') ?? 'finalized'
const out = arg('out')

const hex = (b) => '0x' + Buffer.from(b).toString('hex')
const unhex = (s) => Buffer.from(s.replace(/^0x/, ''), 'hex')
const sha = (a, b) => createHash('sha256').update(a).update(b).digest()
const ZERO = Buffer.alloc(32)
const chunk = (b) => Buffer.concat([Buffer.from(b), Buffer.alloc(32 - b.length)])
const u64 = (n) => {
  const b = Buffer.alloc(8)
  b.writeBigUInt64LE(BigInt(n))
  return chunk(b)
}
const fail = (why) => {
  console.error(`fork-witness: ${why}`)
  process.exit(1)
}
const note = (s) => console.error(s)

async function get(base, path, accept = 'application/json') {
  const r = await fetch(base + path, { headers: { accept, 'user-agent': 'curl/8' } })
  if (r.status === 404) return null
  if (!r.ok) fail(`${base}${path}: HTTP ${r.status}`)
  return accept === 'application/json' ? r.json() : { bytes: new Uint8Array(await r.arrayBuffer()), fork: r.headers.get('eth-consensus-version') }
}

// by hand, apart from Lodestar: the roots of a beacon block header and of `Fork`, and a branch folded bottom up
const headerRoot = (h, stateRoot = unhex(h.state_root)) => {
  const leaves = [u64(h.slot), u64(h.proposer_index), unhex(h.parent_root), stateRoot, unhex(h.body_root), ZERO, ZERO, ZERO]
  const pair = (l) => l.reduce((o, x, i) => (i % 2 ? [...o, sha(l[i - 1], x)] : o), [])
  return pair(pair(pair(leaves)))[0]
}
const forkRoot = (previous, current, epoch) => sha(sha(chunk(previous), chunk(current)), sha(u64(epoch), ZERO))
const fold = (leaf, branch, index) => {
  let [node, at] = [leaf, index]
  for (const sibling of branch) {
    node = at & 1 ? sha(sibling, node) : sha(node, sibling)
    at >>= 1
  }
  return node
}

// where Lodestar puts what this script reads in a Gloas state
const State = ssz.gloas.BeaconState
const place = (...path) => State.getPathInfo(path).gindex
const gindex = place('fork')
note(`Lodestar: generalized index of BeaconState.fork = ${gindex} (depth ${gindex.toString(2).length - 1}, node ${gindex - (1n << BigInt(gindex.toString(2).length - 1))})`)
if (gindex !== FORK_GINDEX) fail(`Lodestar puts fork at generalized index ${gindex}, not ${FORK_GINDEX}: the program's FORK_INDEX would not hold`)

const made = stateUrl ? await fromState() : await fromUpdate()
const { update, fork, branch, stateRoot } = made

// what the program asks, checked here first
const bits = unhex(update.sync_aggregate.sync_committee_bits)
const signed = bits.reduce((n, b) => n + b.toString(2).replaceAll('0', '').length, 0)
note(`signature: at slot ${update.signature_slot}, ${signed} of ${bits.length * 8} signed`)
if (signed * 3 < bits.length * 8 * 2) fail('less than two thirds of the committee signed this header: take another')
note(`branch length ${branch.length}`)
if (branch.length !== FORK_DEPTH) fail(`the branch has ${branch.length} hashes, not ${FORK_DEPTH}`)
const leaf = forkRoot(fork.previousVersion, fork.currentVersion, fork.epoch)
if (!leaf.equals(Buffer.from(ssz.phase0.Fork.hashTreeRoot(fork)))) fail("the root of `fork` by hand is not Lodestar's")
if (!fold(leaf, branch, Number(FORK_GINDEX) - (1 << FORK_DEPTH)).equals(stateRoot)) fail('the branch does not reach the state root at node 10 of depth 5')
if (hex(stateRoot) !== update.attested_header.beacon.state_root) fail("the state root is not the attested header's")
note(`fork: previous_version ${hex(fork.previousVersion)}, current_version ${hex(fork.currentVersion)}, epoch ${fork.epoch}`)
note(`  root ${hex(leaf)}; with the branch, at node 10 of depth 5, it reaches the header's state root: yes`)

// Where a walk can take this witness (the top of this file).
const period = (slot) => Math.floor(slot / 8192)
const [signedIn, beganIn] = [period(Number(update.signature_slot)), period(fork.epoch * 32)]
note(`signed in sync period ${signedIn}; this fork began in sync period ${beganIn}`)
// A fork whose epoch is a multiple of 256 begins with a sync period (mainnet's planned 505,600 and Sepolia's 353,024
// both do). Every update signed before it is then of an earlier period, so the walk meets the fork in period
// beganIn - 1 at most and holds no committee past beganIn: a witness signed one period on already cannot be taken.
const lastHeld = fork.epoch % 256 === 0 ? beganIn : beganIn + 1
if (signedIn > lastHeld) {
  note(
    `note: a walk from an anchor before this fork cannot take this witness: it holds the committees of periods ${beganIn - 1} to ${lastHeld} at most when it meets the fork.\n` +
      `      For such a walk make the witness of sync period ${beganIn} (slots ${beganIn * 8192} to ${(beganIn + 1) * 8192 - 1}, from epoch ${fork.epoch} on): --update-period ${beganIn}, or a state of that period.`,
  )
}

const witness = { update, epoch: String(fork.epoch), version: hex(fork.currentVersion), branch: branch.map(hex) }
const text = JSON.stringify(witness, null, 1) + '\n'
if (out) {
  writeFileSync(out, text, { flag: 'wx' })
  note(`wrote ${out}`)
} else {
  process.stdout.write(text)
}

async function fromState() {
  // 1. the state, and the block X it is the post-state of
  const served = await get(stateUrl, `/eth/v2/debug/beacon/states/${stateId}`, 'application/octet-stream')
  if (!served) fail(`${stateUrl} serves no state "${stateId}"`)
  if (served.fork && served.fork !== 'gloas') fail(`the state is a ${served.fork} state: a fork witness is made from a Gloas state`)
  const state = State.deserializeToView(served.bytes)
  const stateRoot = Buffer.from(state.hashTreeRoot())
  const latest = state.latestBlockHeader.toValue()
  if (latest.slot !== state.slot) fail(`the state is at slot ${state.slot}, past its latest block (slot ${latest.slot}): not a block's post-state`)
  if (!Buffer.from(latest.stateRoot).equals(ZERO)) fail("the state's latest block header already carries a state root: not a block's post-state")
  const blockRoot = Buffer.from(ssz.phase0.BeaconBlockHeader.hashTreeRoot({ ...latest, stateRoot }))
  note(`state "${stateId}" from ${stateUrl}: ${served.bytes.length} bytes, slot ${state.slot}, hash_tree_root ${hex(stateRoot)}`)
  note(`block X: slot ${latest.slot}, root ${hex(blockRoot)}`)

  const known = await get(beaconUrl, `/eth/v1/beacon/headers/${hex(blockRoot)}`)
  if (!known) fail(`${beaconUrl} does not know the block ${hex(blockRoot)}`)
  const x = known.data.header.message
  if (known.data.root !== hex(blockRoot) || x.state_root !== hex(stateRoot) || Number(x.slot) !== latest.slot) {
    fail(`the beacon node's block ${known.data.root} (state root ${x.state_root}) is not the block of this state`)
  }
  note(`  hash_tree_root(state) == X.state_root at ${beaconUrl}: yes`)

  // 2. X's light-client header
  const bootstrap = await get(beaconUrl, `/eth/v1/beacon/light_client/bootstrap/${hex(blockRoot)}`)
  if (!bootstrap) fail(`${beaconUrl} serves no light-client bootstrap for ${hex(blockRoot)}`)
  const attested_header = bootstrap.data.header
  if (!headerRoot(attested_header.beacon).equals(blockRoot)) fail("the bootstrap's header is not X")

  // 3. the first block after X: its sync aggregate signs X's root
  let next = null
  for (let slot = latest.slot + 1; slot <= latest.slot + 64 && !next; slot++) {
    next = await get(beaconUrl, `/eth/v2/beacon/blocks/${slot}`)
  }
  if (!next) fail('no block in the 64 slots after X')
  const block = next.data.message
  if (block.parent_root !== hex(blockRoot)) fail(`the block at slot ${block.slot} does not build on X (its parent is ${block.parent_root})`)
  note(`the block at slot ${block.slot} builds on X: its sync aggregate signs X`)

  // 4. `fork` in the state, and its branch
  const branch = new Tree(state.node).getSingleProof(gindex).map((b) => Buffer.from(b))
  return {
    update: { attested_header, sync_aggregate: block.body.sync_aggregate, signature_slot: String(block.slot) },
    fork: state.fork.toValue(),
    branch,
    stateRoot,
  }
}

async function fromUpdate() {
  // the places this reading rests on, as Lodestar has them in a Gloas state
  const want = { genesisTime: 4n, genesisValidatorsRoot: 40n, slot: 41n, fork: 42n, latestBlockHeader: 43n }
  for (const [field, g] of Object.entries(want)) {
    if (place(field) !== g) fail(`Lodestar puts ${field} at generalized index ${place(field)}, not ${g}`)
  }
  if (place('finalizedCheckpoint', 'root') !== 735n) fail(`Lodestar puts the finalized root at generalized index ${place('finalizedCheckpoint', 'root')}, not 735`)

  // 1. the update
  const served = await get(beaconUrl, `/eth/v1/beacon/light_client/updates?start_period=${updatePeriod}&count=1`)
  const u = served?.[0]?.data
  if (!u) fail(`${beaconUrl} serves no light-client update for sync period ${updatePeriod}`)
  const x = u.attested_header.beacon
  if (Math.floor(Number(x.slot) / 8192) !== Number(updatePeriod)) fail(`the node's update is of slot ${x.slot}, not of sync period ${updatePeriod}`)
  if (u.attested_header.execution_block_hash === undefined) {
    fail(`the node's update of sync period ${updatePeriod} (header at slot ${x.slot}) is from before Gloas: take --update-period ${Number(updatePeriod) + 1}`)
  }
  const stateRoot = unhex(x.state_root)
  note(`update of sync period ${updatePeriod} from ${beaconUrl}: header X at slot ${x.slot}, state root ${x.state_root}`)

  // 2. the fork in force at X, by the node's schedule
  const epoch = Math.floor(Number(x.slot) / 32)
  const schedule = (await get(beaconUrl, '/eth/v1/config/fork_schedule'))?.data
  if (!schedule) fail(`${beaconUrl} serves no fork schedule`)
  const at = schedule.filter((f) => BigInt(f.epoch) <= BigInt(epoch)).sort((a, b) => Number(BigInt(b.epoch) - BigInt(a.epoch)))[0]
  if (!at) fail('the fork schedule has no fork at X')
  const fork = { previousVersion: unhex(at.previous_version), currentVersion: unhex(at.current_version), epoch: Number(at.epoch) }
  const genesis = (await get(beaconUrl, '/eth/v1/beacon/genesis'))?.data
  if (!genesis) fail(`${beaconUrl} serves no genesis`)

  // 3. the branch of `fork` (generalized index 42), bottom up: nodes 43, 20, 11, 4, 3
  const finality = u.finality_branch.map(unhex)
  if (finality.length !== 9) fail(`the update's finality branch has ${finality.length} hashes, not the 9 of a Gloas state`)
  // A node that did not have the finalized block sends a zero finalized header and a zero branch. Nothing of X's
  // state can be read from that, and no branch is guessed.
  if (finality.every((h) => h.equals(ZERO))) {
    fail(
      `the node's update of sync period ${updatePeriod} carries no finality branch (all zero: the node did not have the finalized block when it made the update), so the witness cannot be made from it. ` +
        `--state-url is needed: node fork-witness.mjs --state-url <beacon API that serves a state> --state-id <a slot of sync period ${updatePeriod} that has a block>. Or ask another node for its update of that period.`,
    )
  }
  // the finality branch runs from the finalized root (735) up: its first six hashes lead to node 11, then come the
  // siblings 10, 4 and 3
  if (!fold(headerRoot(u.finalized_header.beacon), finality, 735 - 512).equals(stateRoot)) fail("the update's finality branch does not reach X's state root")
  const node11 = fold(headerRoot(u.finalized_header.beacon), finality.slice(0, 6), 735 - 512)
  const [node10, node4, node3] = finality.slice(6)
  if (!node4.equals(u64(genesis.genesis_time))) fail("the finality branch's node 4 is not the genesis time")
  const node43 = headerRoot(x, ZERO) // X's post-state holds X's header with its state root still zero
  const node20 = sha(unhex(genesis.genesis_validators_root), u64(x.slot))
  const leaf = forkRoot(fork.previousVersion, fork.currentVersion, fork.epoch)
  if (!sha(node20, sha(leaf, node43)).equals(node10)) {
    fail("the first five fields put together here (genesis validators root, slot, fork, latest block header) are not those of X's state")
  }
  note('  the genesis validators root, X\'s slot, this fork and X\'s own header hash to the node the finality branch has beside them: yes')
  return {
    update: { attested_header: u.attested_header, sync_aggregate: u.sync_aggregate, signature_slot: u.signature_slot },
    fork,
    branch: [node43, node20, node11, node4, node3],
    stateRoot,
  }
}
