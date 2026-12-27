#!/usr/bin/env node
// The fixture `tests/mainnet_live.rs` and `tests/sepolia_live.rs` read: what the redeemer's host fetches for the light
// client, from a public beacon node, as that node serves it.
//
//   node fetch-live.mjs <mainnet|sepolia> <out.json> [beacon API URL]
//
// Saves `{ chain, source, anchor, anchor_slot, now, bootstrap, updates, finality_update }`: the bootstrap of the
// anchor the build for that chain pins (read from `../program/src/shared.rs`, so the two cannot drift), every update
// from the anchor's sync period on (128 a request, as the host asks), the node's finality update, and the slot of the
// wall clock. Public chain data only; nothing is sent but the requests.
import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const DEFAULT = {
  mainnet: 'https://ethereum-beacon-api.publicnode.com',
  sepolia: 'https://ethereum-sepolia-beacon-api.publicnode.com',
}
const [chain, out, base = DEFAULT[chain]] = process.argv.slice(2)
if (!DEFAULT[chain] || !out) {
  console.error('usage: node fetch-live.mjs <mainnet|sepolia> <out.json> [beacon API URL]')
  process.exit(2)
}

// the chain's constants in the build
const shared = readFileSync(fileURLToPath(new URL('../program/src/shared.rs', import.meta.url)), 'utf8')
const from = shared.indexOf(`#[cfg(feature = "${chain}")]\npub mod chain`)
if (from < 0) throw new Error(`shared.rs: no chain module for ${chain}`)
const module = shared.slice(from, shared.indexOf('\n}\n', from))
const pin = (re, what) => {
  const m = module.match(re)
  if (!m) throw new Error(`shared.rs: no ${chain} ${what}`)
  return m[1].replaceAll('_', '')
}
const anchor = '0x' + pin(/pub const ANCHOR: B256 = b256!\("([0-9a-f]{64})"\)/, 'ANCHOR')
const anchorSlot = Number(pin(/pub const ANCHOR_SLOT: u64 = ([0-9_]+);/, 'ANCHOR_SLOT'))
const genesisTime = Number(pin(/pub const GENESIS_TIME: u64 = ([0-9_]+);/, 'GENESIS_TIME'))

const url = base.replace(/\/+$/, '')
async function get(path) {
  const r = await fetch(url + path, { headers: { accept: 'application/json', 'user-agent': 'curl/8' } })
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`)
  return r.json()
}

const bootstrap = (await get(`/eth/v1/beacon/light_client/bootstrap/${anchor}`)).data
if (Number(bootstrap.header.beacon.slot) !== anchorSlot) throw new Error('the bootstrap is not at the anchor slot')

const updates = []
let period = Math.floor(anchorSlot / 8192)
for (let i = 0; i < 64; i++) {
  const batch = await get(`/eth/v1/beacon/light_client/updates?start_period=${period}&count=128`)
  for (const u of batch) updates.push(u.data)
  if (batch.length < 128) break
  period += batch.length
}
const finality_update = (await get('/eth/v1/beacon/light_client/finality_update')).data
const now = Math.floor((Date.now() / 1000 - genesisTime) / 12)

writeFileSync(out, JSON.stringify({ chain, source: url, anchor, anchor_slot: anchorSlot, now, bootstrap, updates, finality_update }) + '\n')
console.log(
  `${out}: ${chain}, anchor slot ${anchorSlot}, ${updates.length} updates (signature slots ${updates.map((u) => u.signature_slot).join(', ')}), ` +
    `finality update: finalized slot ${finality_update.finalized_header.beacon.slot}, signature slot ${finality_update.signature_slot}; now ${now}`,
)
