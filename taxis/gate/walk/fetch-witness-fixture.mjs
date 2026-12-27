#!/usr/bin/env node
// The fixture `tests/fork_witness_sepolia.rs` reads: a fork witness made from live Sepolia data
// (`../fork-witness.mjs`) and a light-client store to check it against.
//
//   node ../fork-witness.mjs --state-url <checkpoint-sync URL> --beacon-url <beacon API URL> --out witness.json
//   node fetch-witness-fixture.mjs witness.json <out.json> [beacon API URL]
//
// Saves `{ source, bootstrap, bootstrap_root, witness, now }`. The bootstrap is of an earlier epoch-boundary block in
// the sync period of the witness's signature slot: the light client takes a header only when it is newer than the
// store's finalized one, and checks its signature against the committee of the store's period. `now` is the slot of
// the wall clock. Public chain data only; nothing is sent but the requests.
import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const [witnessFile, out, base = 'https://ethereum-sepolia-beacon-api.publicnode.com'] = process.argv.slice(2)
if (!witnessFile || !out) {
  console.error('usage: node fetch-witness-fixture.mjs <witness.json> <out.json> [beacon API URL]')
  process.exit(2)
}
const witness = JSON.parse(readFileSync(witnessFile, 'utf8'))

// the Sepolia genesis time of the build
const shared = readFileSync(fileURLToPath(new URL('../program/src/shared.rs', import.meta.url)), 'utf8')
const sepolia = shared.slice(shared.indexOf('#[cfg(feature = "sepolia")]\npub mod chain'))
const genesisTime = Number(sepolia.match(/pub const GENESIS_TIME: u64 = ([0-9_]+);/)[1].replaceAll('_', ''))

const url = base.replace(/\/+$/, '')
async function get(path) {
  const r = await fetch(url + path, { headers: { accept: 'application/json', 'user-agent': 'curl/8' } })
  if (r.status === 404) return null
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`)
  return r.json()
}

const signatureSlot = Number(witness.update.signature_slot)
const attestedSlot = Number(witness.update.attested_header.beacon.slot)
const periodStart = Math.floor(signatureSlot / 8192) * 8192
let found = null
// epoch boundaries before the witness's header, newest first, down to the start of the period
for (let slot = Math.floor((attestedSlot - 1) / 32) * 32; slot >= periodStart && !found; slot -= 32) {
  const header = await get(`/eth/v1/beacon/headers/${slot}`)
  if (!header) continue
  const root = header.data.root
  const bootstrap = await get(`/eth/v1/beacon/light_client/bootstrap/${root}`)
  if (bootstrap) found = { root, slot, bootstrap: bootstrap.data }
}
if (!found) throw new Error(`no bootstrap for an epoch boundary in [${periodStart}, ${attestedSlot}): take a witness later in its sync period`)
const now = Math.floor((Date.now() / 1000 - genesisTime) / 12)
if (now < signatureSlot) throw new Error('the clock is before the signature slot')

writeFileSync(out, JSON.stringify({ source: url, bootstrap: found.bootstrap, bootstrap_root: found.root, witness, now }) + '\n')
console.log(
  `${out}: bootstrap at slot ${found.slot} (${found.root}), witness header at slot ${attestedSlot}, signed at slot ${signatureSlot} ` +
    `(sync period ${Math.floor(signatureSlot / 8192)}), now ${now}`,
)
