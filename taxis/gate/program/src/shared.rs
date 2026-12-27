//! What the gate program and the redeemer's host share: the chain's pinned constants, the input layout and the walk of
//! the light client from the anchor to a finalized header. The host includes this file as is (`#[path]`), so the two
//! cannot drift apart.
//!
//! Gloas changes the formats the light client reads (the header, and where the state keeps what a proof opens), so
//! every header must be read in the format its slot has, and the walk has to know the epoch Gloas began at. A build
//! for a chain where Gloas is history pins it (`chain::GLOAS`, Sepolia). A build for a chain where Gloas has only a
//! planned date does not (mainnet): a date can move, and a build that carried the wrong one would open nothing from
//! the planned epoch on. Such a build works in two ways, and needs no date for either:
//!
//! * until Gloas, with no witness: every update and the finality update must be signed, by two thirds of its
//!   committee, under the last version before Gloas. A committee signs under the version of the slot it signs at, and
//!   never under the old version once Gloas has begun, so a header signed this way, and the finalized header older
//!   than it, are from before Gloas and are read in the earlier format;
//! * from Gloas on, with a fork witness (`ForkWitness`): the chain's own state says when Gloas began. The witness is
//!   one header signed by two thirds of a committee the walk has reached and the branch of `fork` in that header's
//!   state: `{ previous version: the last before Gloas, current version, epoch }`. From there on the walk holds the
//!   epoch and the version exactly, as a build that pins them does. The witness is the same for every lock and every
//!   proof: it is made once, by anyone, from public data.
use alloy_primitives::{b256, fixed_bytes, B256};
use helios_consensus_core::{
    apply_bootstrap, apply_finality_update, apply_update, calc_sync_period,
    consensus_spec::MainnetConsensusSpec,
    get_bits,
    types::{
        Bootstrap, FinalityUpdate, Fork, Forks, GenericUpdate, LightClientHeader, LightClientStore, OptimisticUpdate,
        SyncCommittee, Update,
    },
    verify_bootstrap, verify_finality_update, verify_optimistic_update, verify_update,
};
use taxis_gate_core::{
    fork_in_gloas_state, later_fork_version, later_forks_fit, two_thirds, Burn, Gloas, LaterFork, SLOTS_PER_EPOCH,
};
use serde::{Deserialize, Serialize};

pub type S = MainnetConsensusSpec;

/// The chain this build opens locks for. One build per chain: its vkey is the lock's `gateVkey`.
#[cfg(feature = "sepolia")]
pub mod chain {
    use super::*;
    pub const CHAIN_ID: u64 = 11155111;
    pub const GENESIS_TIME: u64 = 1_655_733_600;
    pub const GENESIS_ROOT: B256 = b256!("d8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078");
    /// the weak-subjectivity anchor: the finalized checkpoint at slot 11,734,464 (period 1432), fetched 2026-12-06.
    /// Its bootstrap's committee branch was checked against the header's state root apart from this program.
    pub const ANCHOR: B256 = b256!("0fd84a98197c1728ce08ff1ebc4531cb62daba73f95e11bfbe1148c3960a9300");
    pub const ANCHOR_SLOT: u64 = 11_734_464;
    /// the last version before Gloas (Fulu's)
    pub const BEFORE_GLOAS: [u8; 4] = [0x90, 0, 0, 0x75];
    /// Gloas is history on Sepolia (epoch 353,024, before the anchor), so this build pins it and takes no fork witness
    pub const GLOAS: Option<Gloas> = Some(Gloas { epoch: 353024, version: [0x90, 0, 0, 0x76] });
    /// helios 0.12.1's Sepolia schedule up to Fulu, which the chain's own `/eth/v1/config/fork_schedule` matches. Gloas
    /// is filled in by `schedule`.
    pub fn forks() -> Forks {
        let f = |epoch: u64, v| Fork { epoch, fork_version: v };
        Forks {
            genesis: f(0, fixed_bytes!("90000069")),
            altair: f(50, fixed_bytes!("90000070")),
            bellatrix: f(100, fixed_bytes!("90000071")),
            capella: f(56832, fixed_bytes!("90000072")),
            deneb: f(132608, fixed_bytes!("90000073")),
            electra: f(222464, fixed_bytes!("90000074")),
            fulu: f(272640, BEFORE_GLOAS.into()),
            gloas: f(u64::MAX, fixed_bytes!("00000000")),
        }
    }
}

/// Ethereum mainnet. Build with `--no-default-features --features mainnet`.
#[cfg(feature = "mainnet")]
pub mod chain {
    use super::*;
    pub const CHAIN_ID: u64 = 1;
    pub const GENESIS_TIME: u64 = 1_606_824_023;
    pub const GENESIS_ROOT: B256 = b256!("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95");
    /// the weak-subjectivity anchor: the finalized checkpoint at slot 15,926,592 (epoch 497,706, period 1944), fetched
    /// 2026-12-22. Lighthouse 8.3.3 and Lodestar 2.1.0 named the same checkpoint and served the same bootstrap; its header
    /// hashes to this root and its committee branch reaches the header's state root (`taxis/gate/check-chain.py`).
    pub const ANCHOR: B256 = b256!("1f0560ca47b7da708708405ec444a97fbebf6a4e58593aad247864093027b498");
    pub const ANCHOR_SLOT: u64 = 15_926_592;
    /// the last version before Gloas (Fulu's)
    pub const BEFORE_GLOAS: [u8; 4] = [6, 0, 0, 0];
    /// Gloas is not live on mainnet at this anchor: it has a planned date (epoch 505,600 in `eth-clients/mainnet`
    /// `metadata/config.yaml` at its commit 3a84741ff9 of 2026-12-18), and a planned date can move. So this build pins
    /// neither its epoch nor its version: until Gloas it walks under Fulu's version alone, and from Gloas on it reads
    /// both from the chain's own state (`ForkWitness`). Whenever Gloas comes, this build follows it.
    pub const GLOAS: Option<Gloas> = None;
    /// mainnet's schedule up to Fulu, as `eth-clients/mainnet` `metadata/config.yaml` gives it: history, final. Gloas
    /// is filled in by `schedule` once the walk knows it.
    pub fn forks() -> Forks {
        let f = |epoch: u64, v| Fork { epoch, fork_version: v };
        Forks {
            genesis: f(0, fixed_bytes!("00000000")),
            altair: f(74240, fixed_bytes!("01000000")),
            bellatrix: f(144896, fixed_bytes!("02000000")),
            capella: f(194048, fixed_bytes!("03000000")),
            deneb: f(269568, fixed_bytes!("04000000")),
            electra: f(364032, fixed_bytes!("05000000")),
            fulu: f(411392, BEFORE_GLOAS.into()),
            gloas: f(u64::MAX, fixed_bytes!("00000000")),
        }
    }
}

#[cfg(all(feature = "sepolia", feature = "mainnet"))]
compile_error!("a gate build is for one chain: pick `sepolia` or `mainnet`, not both");
#[cfg(not(any(feature = "sepolia", feature = "mainnet")))]
compile_error!("a gate build needs its chain: `sepolia` (the default) or `mainnet`");

/// The schedule a signature at `signature_slot` is checked under.
///
/// While the walk knows no Gloas (`None`): the pinned schedule up to Fulu, with Gloas never. Every signature is then
/// checked under Fulu's version and every header and state read in the earlier format, and `later` is not read.
/// Once it does (`Some`): Gloas at its epoch, with the version of the later fork in force at the signature, if any, in
/// its place. The epoch stays, so a header after a later fork is still read in the Gloas format.
pub fn schedule(gloas: Option<Gloas>, later: &[LaterFork], signature_slot: u64) -> Forks {
    let mut f = chain::forks();
    if let Some(g) = gloas {
        f.gloas = Fork { epoch: g.epoch, fork_version: later_fork_version(g.version, later, signature_slot).into() };
    }
    f
}

/// The chain's own record of when Gloas began, for a build that does not pin it (see the top of this file).
///
/// `update` is an optimistic update as a beacon node serves it: a header and the sync committee's signature over it.
/// `branch` shows that header's state to hold `fork = { previous version: chain::BEFORE_GLOAS, current version:
/// version, epoch }` at the place a Gloas state keeps it (`taxis_gate_core::FORK_INDEX`). The upgrade to Gloas writes
/// exactly that into the state, and it stays until the next fork, so any header of the Gloas era serves.
///
/// The walk takes it once, before the update numbered `before` (or before the finality update, when `before` is the
/// number of updates): the updates before it are checked as before Gloas, everything after it with Gloas known. The
/// signature must be by a committee the walk holds at that point (the current one or the next), so the header is one
/// from the sync period Gloas began in or the one after the last update before it; the redeemer's host places it.
/// Nothing else vouches for a witness and nothing needs to: a header two thirds of the committee signed is the
/// chain's, and its state says what it says.
#[derive(Serialize, Deserialize, Clone)]
pub struct ForkWitness {
    pub before: u32,
    pub update: OptimisticUpdate<S>,
    pub epoch: u64,
    pub version: [u8; 4],
    pub branch: Vec<B256>,
}

/// What a fork witness shows, checked against a light-client store: `Gloas { epoch, version }` when two thirds of a
/// committee the store holds (its current one or the next) signed the witness's header under that version, the header
/// is of that epoch or later, and its state holds `fork = { chain::BEFORE_GLOAS, version, epoch }` where a Gloas state
/// keeps it. `now` bounds the signature slot as it does an update's.
pub fn learn_gloas(store: &LightClientStore<S>, later: &[LaterFork], now: u64, w: &ForkWitness) -> Result<Gloas, String> {
    let g = Gloas { epoch: w.epoch, version: w.version };
    let header = w.update.attested_header();
    let x = header.beacon();
    // the witness header is of the Gloas era it speaks of
    match g.epoch.checked_mul(SLOTS_PER_EPOCH) {
        Some(first) if x.slot >= first => {}
        _ => return Err("the fork witness's header is from before the epoch it names".into()),
    }
    if g.version == chain::BEFORE_GLOAS {
        return Err("the fork witness names the version before Gloas as Gloas's".into());
    }
    if !later_forks_fit(g.epoch, later) {
        return Err("the later forks do not follow Gloas in order".into());
    }
    let bits = &w.update.sync_aggregate().sync_committee_bits;
    if !two_thirds(get_bits::<S>(bits), bits.len() as u64) {
        return Err("the fork witness is signed by less than two thirds of its committee".into());
    }
    // a committee the store holds signed this header, under the version the witness names
    verify_optimistic_update(&w.update, now, store, chain::GENESIS_ROOT, &schedule(Some(g), &[], 0))
        .map_err(|e| format!("fork witness: {e}"))?;
    // and that header's state records the upgrade: from the version before Gloas, to this version, at this epoch
    if !fork_in_gloas_state(x.state_root, chain::BEFORE_GLOAS, g.version, g.epoch, &w.branch) {
        return Err("the fork witness's state does not hold this fork".into());
    }
    Ok(g)
}

/// A step an update showed and the walk has not taken (`Walker::update`, `Walker::cross`).
struct Pending {
    /// the store the update was verified against: its sync period, and its next committee (none for a step that
    /// teaches it; for a handoff the committee the update's signature was checked against)
    period: u64,
    known_next: Option<SyncCommittee<S>>,
    /// the update's attested header, and the next committee that header's state names
    header: LightClientHeader,
    next: SyncCommittee<S>,
}

/// The light client on its way from the anchor: the store, and Gloas once the walk knows it. After an `Err` a walker
/// must not be used again: a step may have been taken for the input that failed (`cross`).
pub struct Walker<'a> {
    /// `store.finalized_header` is a finalized header, except after a handoff without finality (`cross`): then it is
    /// the header that handoff took, until helios applies a finalized header past it. Only `walk` gives a head.
    pub store: LightClientStore<S>,
    pub gloas: Option<Gloas>,
    later: &'a [LaterFork],
    now: u64,
    /// the step the last such update showed, until an input needs it or helios moves the store (`cross`)
    pending: Option<Pending>,
    /// the slot of the last header a handoff took without finality, if any (`cross`)
    unfinal: Option<u64>,
}

impl<'a> Walker<'a> {
    /// At the pinned anchor: the bootstrap is the pinned checkpoint and its committee is proven in that header's state.
    /// The anchor is read in the format the build has for it: Gloas where the build pins a Gloas before it, the
    /// earlier format where the build pins none (its anchor is a header from before Gloas, by its pinned root).
    pub fn start(bootstrap: &Bootstrap<S>, later: &'a [LaterFork], now: u64) -> Result<Self, String> {
        let gloas = chain::GLOAS;
        if let Some(g) = gloas {
            if !later_forks_fit(g.epoch, later) {
                return Err("the later forks do not follow Gloas in order".into());
            }
        }
        verify_bootstrap(bootstrap, chain::ANCHOR, &schedule(gloas, &[], 0)).map_err(|e| format!("not the pinned anchor: {e}"))?;
        let mut store = LightClientStore::<S>::default();
        apply_bootstrap(&mut store, bootstrap);
        if store.finalized_header.beacon().slot != chain::ANCHOR_SLOT {
            return Err("the bootstrap is not at the anchor's slot".into());
        }
        Ok(Self { store, gloas, later, now, pending: None, unfinal: None })
    }

    /// Learn Gloas from the chain's own state. Refused when the walk already knows it (a build that pins Gloas takes no
    /// witness, and a walk takes one once).
    pub fn learn(&mut self, w: &ForkWitness) -> Result<Gloas, String> {
        if self.gloas.is_some() {
            return Err("Gloas is already known: a fork witness is taken once, and never by a build that pins Gloas".into());
        }
        // Gloas began after the anchor: a build that pins no Gloas reads its anchor in the earlier format
        if w.epoch.checked_mul(SLOTS_PER_EPOCH).map_or(true, |first| first <= chain::ANCHOR_SLOT) {
            return Err("the fork witness names an epoch at or before the anchor".into());
        }
        // the pending step, if this signature needs it: for a witness two thirds signed, as for an update
        let bits = &w.update.sync_aggregate().sync_committee_bits;
        if two_thirds(get_bits::<S>(bits), bits.len() as u64) {
            self.cross(*w.update.signature_slot());
        }
        let g = learn_gloas(&self.store, self.later, self.now, w)?;
        self.gloas = Some(g);
        Ok(g)
    }

    /// Take the pending step, if an input signed at `signature_slot` cannot be checked without it. The caller has
    /// counted that two thirds of the input's signer bits are set; its signature is checked after this, and `walk`
    /// stops at an input that fails.
    ///
    /// helios checks a signature of the store's period, and of the period after it when the store knows its next
    /// committee; a later one it refuses (`InvalidPeriod`). The step is taken only for a signature of the first period
    /// it refuses. So where helios alone carries a walk through, nothing here touches the store, and the walk is
    /// helios's own.
    ///
    /// * Learn (the store knows no next committee): the pending update's next committee becomes the store's.
    /// * Hand off (it knows one): that committee becomes the current one, the pending update's becomes the next, and
    ///   its attested header becomes `store.finalized_header`. That header is not final: it marks the store's period,
    ///   and its slot is kept in `unfinal`. While the store holds it, `walk` reads the head from the finality update
    ///   alone.
    ///
    /// Both rest on what helios's own steps rest on: two thirds of a committee the store holds signed a header whose
    /// state names the next committee. Only a finalized header in the update's own period is not asked for.
    ///
    /// The prover chooses when the step is taken: at any handoff, not only in a period that finalized nothing. The
    /// program cannot tell such a period from an update with its finalized header left out, and the real update of a
    /// period's first epochs has none of its own period either, only one of the period before. So a committee the
    /// walk comes to hold is one that a header signed by two thirds of the committee before it names, whether or not
    /// that header's chain went on to finalize. The head is still only a header whose finality an accepted input
    /// proved.
    ///
    /// The step is for the store the update was verified against, in the same period and with the same next
    /// committee. When helios has moved the store since, the step is dropped.
    fn cross(&mut self, signature_slot: u64) {
        let Some(pending) = self.pending.take() else { return };
        let p = calc_sync_period::<S>(self.store.finalized_header.beacon().slot);
        if p != pending.period || self.store.next_sync_committee != pending.known_next {
            return;
        }
        // the first period whose signatures helios refuses for this store
        let beyond = if pending.known_next.is_some() { p + 2 } else { p + 1 };
        if calc_sync_period::<S>(signature_slot) != beyond {
            self.pending = Some(pending);
            return;
        }
        let Pending { known_next, header, next, .. } = pending;
        if let Some(known) = known_next {
            self.store.current_sync_committee = known;
            // the counters and the best update, as helios's own handoff leaves them
            self.store.previous_max_active_participants = self.store.current_max_active_participants;
            self.store.current_max_active_participants = 0;
            self.store.best_valid_update = None;
            self.unfinal = Some(header.beacon().slot);
            self.store.finalized_header = header;
        }
        self.store.next_sync_committee = Some(next);
    }

    /// One handoff. Two thirds of the committee must have signed: the light client moves on nothing less, and before
    /// Gloas is known it is what shows the signed header to be from before Gloas (the top of this file).
    ///
    /// helios moves the store's committees only on an update whose finalized header is in the right sync period: the
    /// store's own period to learn the next committee, the period after it to hand off. A period in which the chain
    /// finalized nothing has no such update, and every input after it is signed by a committee the store does not
    /// hold, so the walk would stop there for good. So an update that helios took without moving the committees is
    /// kept (`pending`) when it carries a next committee (helios has then checked that committee's branch against the
    /// attested header's state root) and, with `p` the store's period:
    ///
    /// * the store knows no next committee and the attested header is of period `p`: the update can teach it. With
    ///   no next committee helios takes only a signature of period `p`, so the store's current committee signed.
    /// * the store knows its next committee and the attested header is of period `p + 1`: the update can hand off.
    ///   A signature slot is after its attested slot and helios takes none past period `p + 1`, so the signature is
    ///   of period `p + 1`, and helios checks such a signature against the known next committee.
    ///
    /// Keeping it changes nothing in the store. The step is taken later, and only if an input needs it (`cross`).
    /// Of several such updates the last one is kept.
    pub fn update(&mut self, u: &Update<S>) -> Result<(), String> {
        let bits = &u.sync_aggregate().sync_committee_bits;
        if !two_thirds(get_bits::<S>(bits), bits.len() as u64) {
            return Err("an update is signed by less than two thirds of its committee".into());
        }
        self.cross(*u.signature_slot());
        verify_update(u, self.now, &self.store, chain::GENESIS_ROOT, &schedule(self.gloas, self.later, *u.signature_slot()))
            .map_err(|e| format!("update: {e}"))?;
        // the store as helios verified the update against it
        let p = calc_sync_period::<S>(self.store.finalized_header.beacon().slot);
        let had_next = self.store.next_sync_committee.is_some();
        apply_update(&mut self.store, u);

        let a = calc_sync_period::<S>(u.attested_header().beacon().slot);
        let learn = !had_next && self.store.next_sync_committee.is_none() && a == p;
        let hand_off = had_next && calc_sync_period::<S>(self.store.finalized_header.beacon().slot) == p && a == p + 1;
        if learn || hand_off {
            // the update as helios read it: the next committee is `Some` only when the update carries one
            let GenericUpdate { attested_header, next_sync_committee, .. } = GenericUpdate::from(u);
            if let Some(next) = next_sync_committee {
                let known_next = self.store.next_sync_committee.clone();
                self.pending = Some(Pending { period: p, known_next, header: attested_header, next });
            }
        }
        Ok(())
    }

    /// The finality update that gives the head, under the same rule.
    pub fn finality(&mut self, u: &FinalityUpdate<S>) -> Result<(), String> {
        let bits = &u.sync_aggregate().sync_committee_bits;
        if !two_thirds(get_bits::<S>(bits), bits.len() as u64) {
            return Err("the finality update is signed by less than two thirds of its committee".into());
        }
        self.cross(*u.signature_slot());
        verify_finality_update(u, self.now, &self.store, chain::GENESIS_ROOT, &schedule(self.gloas, self.later, *u.signature_slot()))
            .map_err(|e| format!("finality update: {e}"))?;
        apply_finality_update(&mut self.store, u);
        Ok(())
    }
}

/// For the tests of the walk crate (`taxis/gate/walk`), which sign a chain of their own: built only under `cfg(test)`,
/// so the program and the host reach a `Walker` through `start` alone, at the pinned anchor.
#[cfg(test)]
#[allow(dead_code)]
impl<'a> Walker<'a> {
    /// a walker at a store the test made, in place of the pinned anchor
    pub(crate) fn at(store: LightClientStore<S>, gloas: Option<Gloas>, later: &'a [LaterFork], now: u64) -> Self {
        Self { store, gloas, later, now, pending: None, unfinal: None }
    }

    pub(crate) fn unfinal(&self) -> Option<u64> {
        self.unfinal
    }

    /// the pending step: the period of the store it is for, its attested header and the next committee it names
    pub(crate) fn pending(&self) -> Option<(u64, &LightClientHeader, &SyncCommittee<S>)> {
        self.pending.as_ref().map(|x| (x.period, &x.header, &x.next))
    }
}

/// What a walk reaches: the finalized header, and Gloas if the walk knows it (pinned or learned). The header is read
/// in the Gloas format only from that epoch on, and never when the walk knows no Gloas (`gloas_epoch`).
pub struct Reached {
    pub head: LightClientHeader,
    pub gloas: Option<Gloas>,
}

impl Reached {
    /// the epoch `taxis_gate_core::header_format_fits` reads the head's format against
    pub fn gloas_epoch(&self) -> u64 {
        self.gloas.map_or(u64::MAX, |g| g.epoch)
    }
}

/// The whole walk the program makes: from the pinned anchor, through every update in order and the finality update, to
/// the head, strictly after the anchor: the newest finalized header an input brought, or the finality update's own
/// while the store still holds a header a handoff took without finality (`walk_from`). The fork witness, if any, is
/// taken where it says.
pub fn walk(input: &GateInputs) -> Result<Reached, String> {
    let witness = input.fork_witness.as_ref();
    let n = input.updates.len();
    if let Some(w) = witness {
        if w.before as usize > n {
            return Err("the fork witness is placed past the last update".into());
        }
    } else if chain::GLOAS.is_none() && !input.later_forks.is_empty() {
        return Err("later forks follow Gloas: none can be named by a walk that knows no Gloas".into());
    }
    let walker = Walker::start(&input.bootstrap, &input.later_forks, input.expected_current_slot)?;
    walk_from(walker, &input.updates, &input.finality_update, witness)
}

/// The walk from a walker at the anchor on: every update in order, the fork witness where it says (`walk` has checked
/// that it is not placed past the last update), the finality update, and the head they leave.
pub(crate) fn walk_from(
    mut walker: Walker<'_>,
    updates: &[Update<S>],
    finality_update: &FinalityUpdate<S>,
    witness: Option<&ForkWitness>,
) -> Result<Reached, String> {
    let n = updates.len();
    for (i, u) in updates.iter().enumerate() {
        if let Some(w) = witness {
            if w.before as usize == i {
                walker.learn(w)?;
            }
        }
        walker.update(u)?;
    }
    if let Some(w) = witness {
        if w.before as usize == n {
            walker.learn(w)?;
        }
    }
    walker.finality(finality_update)?;
    // The head is the store's finalized header, except while the store still holds a header a handoff took without
    // finality. helios replaces the store's header only by a finalized header of a later slot, so a header at or
    // before `unfinal` is that one. The head is then the finality update's own finalized header, as helios read it:
    // `finality` has checked its branch against the state root of a header two thirds of a held committee signed.
    // It may be older than the header the handoff took, or that very header, now shown final.
    let holds_unfinal = walker.unfinal.is_some_and(|s| walker.store.finalized_header.beacon().slot <= s);
    let head = if holds_unfinal {
        match GenericUpdate::from(finality_update).finalized_header {
            Some(finalized) => finalized,
            None => return Err("the finality update names no finalized header, and the walk holds none past a handoff without finality".into()),
        }
    } else {
        walker.store.finalized_header
    };
    // the header read must be one the committee signed for, never the anchor's own
    if head.beacon().slot <= chain::ANCHOR_SLOT {
        return Err("the finalized head did not move past the anchor".into());
    }
    Ok(Reached { head, gloas: walker.gloas })
}

/// what the redeemer's host writes (CBOR)
#[derive(Serialize, Deserialize)]
pub struct GateInputs {
    pub bootstrap: Bootstrap<S>,
    pub updates: Vec<Update<S>>,
    pub finality_update: FinalityUpdate<S>,
    pub expected_current_slot: u64,
    /// the forks the chain has had after Gloas, oldest first; empty until there is one. See
    /// `taxis_gate_core::LaterFork` for why the redeemer may supply them.
    #[serde(default)]
    pub later_forks: Vec<LaterFork>,
    /// the chain's record of when Gloas began, for a build that does not pin it; absent while the walk ends before
    /// Gloas, and always for a build that pins it
    #[serde(default)]
    pub fork_witness: Option<ForkWitness>,
    /// Gloas and after: the bytes of the execution header whose hash the finalized header commits to, as the chain
    /// hashes them (`taxis_gate_core::execution_state_root`): no type here has to know a later fork's fields
    pub execution_header: Option<alloy_primitives::Bytes>,
    /// the burn, by the pool's kind: kind 1 shows a signature, kind 2 the preimage of a hash key
    pub burn: Burn,
}

