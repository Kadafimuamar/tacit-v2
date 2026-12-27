//! The handoff without finality (`shared::Walker::update`, `Walker::cross`) and the rule for the head that goes with it
//! (`shared::walk_from`), over a chain these tests sign themselves (`synth.rs`).
//!
//! Two things are shown throughout. Where helios alone carries a walk through, the walk is helios's own: the store in
//! every field after every step, and the head. Where helios alone stops for good (a sync period in which nothing was
//! finalized), the walk takes the step an update showed, only when an input's signature needs it, and the head is
//! still a header whose finality helios checked.
//!
//! The chain starts in sync period `P`, after the build's real anchor, and is signed under the build's real genesis
//! root and fork version. On the Sepolia build, which pins Gloas before its anchor, every header and state is in the
//! Gloas layout; on the mainnet build, which pins none, they are in the earlier layout, and the last tests learn Gloas
//! from a fork witness and go on in the Gloas layout.
//!
//! A test reaches a `Walker` through `Walker::at`, which exists only under `cfg(test)`: the store is the one
//! `apply_bootstrap` makes from a bootstrap helios verified against that bootstrap's own root, in place of the pinned
//! anchor's. `walk_from` is everything `shared::walk` does after `Walker::start`.
use std::sync::OnceLock;

use alloy_primitives::B256;
use helios_consensus_core::{
    apply_bootstrap, apply_finality_update, apply_update, calc_sync_period,
    types::{FinalityUpdate, GenericUpdate, LightClientHeader, LightClientStore, Update},
    verify_bootstrap, verify_finality_update, verify_update,
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use tree_hash::TreeHash;

use crate::shared::{chain, schedule, walk_from, Walker, S};
use crate::synth::{self, Committee, Era, Make};

/// the sync period the chain of these tests starts in: after the build's anchor
const P: u64 = if cfg!(feature = "mainnet") { 1970 } else { 1440 };
const NOW: u64 = (P + 20) * 8192;

const NO_HEAD: &str = "the finality update names no finalized header, and the walk holds none past a handoff without finality";
const AT_ANCHOR: &str = "the finalized head did not move past the anchor";
const TWO_THIRDS: &str = "an update is signed by less than two thirds of its committee";
const FIN_TWO_THIRDS: &str = "the finality update is signed by less than two thirds of its committee";
const WRONG_PERIOD: &str = "update: invalid sync committee period";
const WRONG_SIGNATURE: &str = "update: invalid sync committee signature";
const WRONG_COMMITTEE: &str = "update: invalid next sync committee proof";
const FIN_WRONG_PERIOD: &str = "finality update: invalid sync committee period";
const FIN_WRONG_SIGNATURE: &str = "finality update: invalid sync committee signature";
const FIN_WRONG_PROOF: &str = "finality update: invalid finality proof";

/// the layout this build reads a header after its anchor in, with no fork witness
fn era() -> Era {
    if chain::GLOAS.is_some() {
        Era::Gloas
    } else {
        Era::Earlier
    }
}

/// the first slot of sync period `P + k`
fn f(k: u64) -> u64 {
    (P + k) * 8192
}

/// the committee of sync period `P + k`, for k up to 5; `c(6)` is a committee of no period
fn c(k: usize) -> &'static Committee {
    static ALL: OnceLock<Vec<Committee>> = OnceLock::new();
    &ALL.get_or_init(|| (0..7u64).map(|n| Committee::new(n + 1)).collect())[k]
}

/// a header at `slot` with nothing in its state that a test opens: one to name as finalized
fn plain(slot: u64) -> LightClientHeader {
    synth::header(era(), slot, synth::any(slot))
}

/// An update or a finality update as the chain makes it: the attested header at `slot` is signed one slot later by
/// `signed` members of the committee of the slot's period, under the version the build's schedule gives; its state
/// names `finalized` and the committee of the period after.
fn make<'a>(slot: u64, finalized: Option<&'a LightClientHeader>, signed: usize) -> Make<'a> {
    let k = (slot / 8192).saturating_sub(P) as usize;
    Make {
        era: era(),
        slot,
        finalized,
        next: Some(c(k + 1)),
        signers: c(k),
        signed,
        signature_slot: slot + 1,
        version: synth::version(chain::GLOAS, slot + 1),
    }
}

/// as `make`, signed by `signers`
fn by<'a>(slot: u64, finalized: Option<&'a LightClientHeader>, signed: usize, signers: &'a Committee) -> Make<'a> {
    let mut m = make(slot, finalized, signed);
    m.signers = signers;
    m
}

fn update(slot: u64, finalized: Option<&LightClientHeader>, signed: usize) -> Update<S> {
    make(slot, finalized, signed).update()
}

fn finality(slot: u64, finalized: Option<&LightClientHeader>, signed: usize) -> FinalityUpdate<S> {
    make(slot, finalized, signed).finality()
}

/// `x` with its JSON changed by `change`
fn changed<T: Serialize + DeserializeOwned>(x: &T, change: impl FnOnce(&mut Value)) -> T {
    let mut v = serde_json::to_value(x).expect("JSON");
    change(&mut v);
    serde_json::from_value(v).expect("the changed value reads back")
}

/// one hash, as JSON, with its last digit changed
fn flip(v: &mut Value) {
    let s = v.as_str().unwrap().to_string();
    let last = if s.ends_with('0') { "1" } else { "0" };
    *v = Value::String(format!("{}{last}", &s[..s.len() - 1]));
}

/// `x` through the bytes the program reads (CBOR)
fn through_cbor<T: Serialize + DeserializeOwned>(x: &T) -> T {
    serde_cbor::from_slice(&serde_cbor::to_vec(x).expect("CBOR")).expect("the value reads back")
}

/// The store a walk starts from, as `Walker::start` leaves it at the pinned anchor: a bootstrap of period `P`, checked
/// by helios against its own root, with the committee of period `P` and no next committee.
fn anchor() -> LightClientStore<S> {
    let (b, root) = synth::bootstrap(era(), f(0) + 64, c(0));
    verify_bootstrap(&b, root, &schedule(chain::GLOAS, &[], 0)).expect("helios verifies the bootstrap of this chain");
    let mut store = LightClientStore::<S>::default();
    apply_bootstrap(&mut store, &b);
    store
}

fn fresh() -> Walker<'static> {
    Walker::at(anchor(), chain::GLOAS, &[], NOW)
}

/// the finalized header of the update of period `P`
fn fp() -> LightClientHeader {
    plain(f(0) + 400)
}

/// the update of period `P`, with finality inside the period: helios learns the committee of period `P + 1` from it
fn up() -> Update<S> {
    update(f(0) + 500, Some(&fp()), 512)
}

/// a walker in period `P` that knows the committee of period `P + 1`
fn started() -> Walker<'static> {
    let mut w = fresh();
    w.update(&up()).expect("the update of period P");
    w
}

/// what helios says of an update against a store, with this build's schedule
fn verify(store: &LightClientStore<S>, u: &Update<S>) -> Result<(), String> {
    verify_update(u, NOW, store, chain::GENESIS_ROOT, &schedule(chain::GLOAS, &[], *u.signature_slot())).map_err(|e| e.to_string())
}

/// what helios says of a finality update against a store, with this build's schedule
fn verify_fin(store: &LightClientStore<S>, u: &FinalityUpdate<S>) -> Result<(), String> {
    verify_finality_update(u, NOW, store, chain::GENESIS_ROOT, &schedule(chain::GLOAS, &[], *u.signature_slot())).map_err(|e| e.to_string())
}

/// helios alone, as the walk used it before the handoff was added: verify, then apply
fn helios(store: &mut LightClientStore<S>, u: &Update<S>) {
    verify(store, u).expect("helios verifies the update");
    apply_update(store, u);
}

/// a store, whole: every field, as JSON
fn whole(store: &LightClientStore<S>) -> Value {
    serde_json::to_value(store).expect("a store as JSON")
}

/// two stores are the same in every field
fn same(a: &LightClientStore<S>, b: &LightClientStore<S>, what: &str) {
    let (a, b) = (whole(a), whole(b));
    if a != b {
        let differ: Vec<&String> = a.as_object().unwrap().keys().filter(|k| a[k.as_str()] != b[k.as_str()]).collect();
        panic!("{what}: the stores differ in {differ:?}");
    }
}

/// the step a walker holds: the period of the store it is for, the slot of its header, the root of the committee it names
fn step(w: &Walker) -> Option<(u64, u64, B256)> {
    w.pending().map(|(p, h, n)| (p, h.beacon().slot, n.tree_hash_root()))
}

/// A walk helios alone carries through, as the walk made it before the handoff was added. After every update and
/// after the finality update the walker's store is helios's own in every field, no header is taken without finality,
/// and the head is the finalized header of helios's store. Gives that head.
fn as_helios_alone(what: &str, updates: &[Update<S>], fin: &FinalityUpdate<S>) -> LightClientHeader {
    let mut w = fresh();
    let mut alone = anchor();
    for u in updates {
        helios(&mut alone, u);
        w.update(u).unwrap_or_else(|e| panic!("{what}: {e}"));
        same(&w.store, &alone, what);
        assert_eq!(w.unfinal(), None, "{what}");
    }
    verify_fin(&alone, fin).unwrap_or_else(|e| panic!("{what}: helios alone refuses the finality update: {e}"));
    apply_finality_update(&mut alone, fin);
    w.finality(fin).unwrap_or_else(|e| panic!("{what}: {e}"));
    same(&w.store, &alone, what);
    assert_eq!(w.unfinal(), None, "{what}");
    let head = walk_from(fresh(), updates, fin, None).unwrap_or_else(|e| panic!("{what}: {e}")).head;
    assert_eq!(head, alone.finalized_header, "{what}: the head is helios's own");
    let (updates, fin) = (through_cbor(&updates.to_vec()), through_cbor(fin));
    assert_eq!(walk_from(fresh(), &updates, &fin, None).expect("the walk, from CBOR").head, head, "{what}, from CBOR");
    head
}

/// a store, as far as a test compares two
#[derive(Debug, PartialEq)]
struct Snap {
    finalized: LightClientHeader,
    current: B256,
    next: Option<B256>,
    optimistic: u64,
    previous_max: u64,
    current_max: u64,
    /// the best valid update's attested and signature slots
    best: Option<(u64, u64)>,
}

fn snap(store: &LightClientStore<S>) -> Snap {
    Snap {
        finalized: store.finalized_header.clone(),
        current: store.current_sync_committee.tree_hash_root(),
        next: store.next_sync_committee.as_ref().map(|n| n.tree_hash_root()),
        optimistic: store.optimistic_header.beacon().slot,
        previous_max: store.previous_max_active_participants,
        current_max: store.current_max_active_participants,
        best: store.best_valid_update.as_ref().map(|u| (u.attested_header.beacon().slot, u.signature_slot)),
    }
}

fn period(store: &LightClientStore<S>) -> u64 {
    calc_sync_period::<S>(store.finalized_header.beacon().slot)
}

/// the finalized header an update of a period without finality carries
#[derive(Clone, Copy, Debug)]
enum Stale {
    /// the last finalized header, which the store already holds
    Same,
    /// a later one, still of the period before
    Newer,
    /// an earlier one
    Older,
    /// none: the zero header and a zero branch
    Zero,
}

fn stale(kind: Stale) -> Option<LightClientHeader> {
    match kind {
        Stale::Same => Some(fp()),
        Stale::Newer => Some(plain(f(0) + 2000)),
        Stale::Older => Some(plain(f(0) + 200)),
        Stale::Zero => None,
    }
}

const STALE: [Stale; 4] = [Stale::Same, Stale::Newer, Stale::Older, Stale::Zero];

/// the slot of the header a handoff into period `P + 1` takes in most tests
fn s1() -> u64 {
    f(1) + 300
}

/// the update of period `P + 1` when nothing was finalized in it: it shows the handoff into that period
fn h1(kind: Stale, signed: usize) -> Update<S> {
    update(s1(), stale(kind).as_ref(), signed)
}

/// a walker in period `P` that holds the step `h1(kind, 342)` shows
fn held(kind: Stale) -> Walker<'static> {
    let mut w = started();
    w.update(&h1(kind, 342)).expect("the update of period P + 1");
    w
}

#[test]
fn the_chain_of_these_tests_is_after_the_anchor_and_in_the_layout_the_build_reads() {
    assert!(f(0) > chain::ANCHOR_SLOT);
    let store = anchor();
    assert_eq!(period(&store), P);
    assert!(store.next_sync_committee.is_none());
    assert_eq!(matches!(store.finalized_header, LightClientHeader::Gloas(_)), era() == Era::Gloas);
    assert_eq!(matches!(up(), Update::Gloas(_)), era() == Era::Gloas);
    assert_eq!(matches!(up(), Update::Electra(_)), era() == Era::Earlier);
}

#[test]
fn helios_checks_every_part_of_an_update_of_this_chain() {
    let w = started();
    let last = fp();
    let good = h1(Stale::Same, 342);
    assert_eq!(verify(&w.store, &good), Ok(()));
    let refused = |what: &str, u: Update<S>, why: &str| assert_eq!(verify(&w.store, &u).err().as_deref(), Some(why), "{what}");

    // the signature: another version, another committee, one signer too many in the bits, another header
    let mut m = make(s1(), Some(&last), 342);
    m.version = [0xde, 0xad, 0xbe, 0xef];
    refused("signed under another version", m.update(), "invalid sync committee signature");
    let mut m = make(s1(), Some(&last), 342);
    m.signers = c(0);
    refused("signed by the committee of the period before", m.update(), "invalid sync committee signature");
    let more = make(s1(), Some(&last), 343).update();
    let bits = serde_json::to_value(&more).unwrap()["sync_aggregate"]["sync_committee_bits"].clone();
    refused("a bit set for a member who did not sign", changed(&good, |v| v["sync_aggregate"]["sync_committee_bits"] = bits), "invalid sync committee signature");
    let name = "attested_header";
    refused(
        "another proposer in the signed header",
        changed(&good, |v| v[name]["beacon"]["proposer_index"] = Value::String("7".into())),
        "invalid sync committee signature",
    );
    // the header's execution proof, the finality branch, the next committee's branch: one hash changed in each
    refused("the execution branch changed", changed(&good, |v| flip(&mut v[name]["execution_branch"][0])), "invalid execution payload proof");
    refused("the finality branch changed", changed(&good, |v| flip(&mut v["finality_branch"][0])), "invalid finality proof");
    refused("the next committee's branch changed", changed(&good, |v| flip(&mut v["next_sync_committee_branch"][0])), "invalid next sync committee proof");
    // the clock
    assert_eq!(
        verify_update(&good, s1(), &w.store, chain::GENESIS_ROOT, &schedule(chain::GLOAS, &[], s1() + 1)).unwrap_err().to_string(),
        "invalid timestamp"
    );
}

/// A build that pins Gloas takes no fork witness, with or without a handoff behind it: its walk already reads Gloas.
#[cfg(feature = "sepolia")]
#[test]
fn a_build_that_pins_gloas_takes_no_fork_witness() {
    let pinned = chain::GLOAS.expect("the Sepolia build pins Gloas");
    let w1 = synth::witness(1, pinned, s1() - 100, c(1), 512, s1() - 99, pinned.version);
    let mut w = started();
    let e = w.learn(&w1).expect_err("a witness for a build that pins Gloas");
    assert!(e.starts_with("Gloas is already known"), "{e}");
    let fin = finality(s1() + 300, Some(&plain(s1() + 200)), 512);
    let e = walk_from(fresh(), &[up(), h1(Stale::Same, 342)], &fin, Some(&w1)).err().expect("the walk with a witness");
    assert!(e.starts_with("Gloas is already known"), "{e}");
}

// 1. A period with finality: nothing changes.
#[test]
fn a_period_with_finality_hands_off_as_helios_alone_does() {
    let mut w = fresh();
    let mut alone = anchor();
    let g1 = plain(f(1) + 400);
    let (u0, u1) = (up(), update(f(1) + 500, Some(&g1), 512));
    for u in [&u0, &u1] {
        w.update(u).expect("an update with finality in its period");
        helios(&mut alone, u);
        same(&w.store, &alone, "an update with finality in its period");
        assert_eq!((w.unfinal(), step(&w)), (None, None), "no step is shown and none is taken");
    }
    let s = snap(&w.store);
    assert_eq!((s.current, s.next), (c(1).root(), Some(c(2).root())));
    assert_eq!(s.finalized, g1);
    assert_eq!(period(&w.store), P + 1);

    // the whole walk, to a head
    let head = plain(f(1) + 600);
    let fin = finality(f(1) + 700, Some(&head), 512);
    assert_eq!(as_helios_alone("a period with finality", &[u0.clone(), u1.clone()], &fin), head);
    assert_eq!(walk_from(fresh(), &[u0, u1], &fin, None).expect("the walk").gloas, chain::GLOAS);
}

// 2. A period without finality.
#[test]
fn a_period_without_finality_is_crossed_when_an_input_needs_it() {
    for kind in STALE {
        let h = h1(kind, 342);
        let attested = h.attested_header();
        assert_eq!(attested.beacon().slot, s1());
        let u2 = update(f(2) + 500, Some(&plain(f(2) + 400)), 512);

        // helios alone takes the update and stays in period P, so it refuses the update of period P + 2, for good
        let mut alone = started().store;
        helios(&mut alone, &h);
        assert_eq!((period(&alone), snap(&alone).current, snap(&alone).next), (P, c(0).root(), Some(c(1).root())), "{kind:?}");
        assert_eq!(verify(&alone, &u2).err().as_deref(), Some("invalid sync committee period"));

        // the walk takes the update as helios does, and holds the step it shows
        let mut w = started();
        w.update(&h).expect("the update of period P + 1");
        same(&w.store, &alone, "the update of a period without finality");
        assert_eq!((w.unfinal(), step(&w)), (None, Some((P, s1(), c(2).root()))), "{kind:?}");
        assert_eq!(w.pending().unwrap().1, &attested);

        // a finality update signed in period P + 1 is checked as helios checks it, and the step stays held
        let fin1 = finality(s1() + 100, Some(&fp()), 512);
        let mut alone1 = alone.clone();
        verify_fin(&alone1, &fin1).expect("helios alone takes a finality update of period P + 1");
        apply_finality_update(&mut alone1, &fin1);
        w.finality(&fin1).expect("a finality update of period P + 1");
        same(&w.store, &alone1, "a finality update of period P + 1");
        assert_eq!((w.unfinal(), step(&w)), (None, Some((P, s1(), c(2).root()))), "{kind:?}");

        // The step itself, seen where an input signed in period P + 2 takes it and is then refused for its signature:
        // the known next committee is current, the update's is next, the update's header marks the period.
        let mut w = held(kind);
        let bad = by(f(2) + 700, Some(&plain(f(2) + 600)), 512, c(6)).finality();
        assert_eq!(w.finality(&bad).err().as_deref(), Some(FIN_WRONG_SIGNATURE));
        let s = snap(&w.store);
        assert_eq!((s.current, s.next), (c(1).root(), Some(c(2).root())), "{kind:?}");
        assert_eq!(s.finalized, attested);
        assert_eq!(period(&w.store), P + 1);
        assert_eq!((w.unfinal(), step(&w)), (Some(s1()), None), "{kind:?}");
        // the counters as helios's own handoff leaves them: 512 signed the update of period P
        assert_eq!((s.previous_max, s.current_max, s.best), (512, 0, None));
        assert!(s.optimistic >= s1());
        // and nothing else of the store moved
        let mut expect = alone.clone();
        expect.current_sync_committee = c(1).keys.clone();
        expect.next_sync_committee = Some(c(2).keys.clone());
        expect.finalized_header = attested.clone();
        (expect.previous_max_active_participants, expect.current_max_active_participants) = (512, 0);
        expect.best_valid_update = None;
        same(&w.store, &expect, "the step");

        // the update of period P + 2 takes the step, and helios then hands off to the committee the step brought
        let mut w = held(kind);
        w.update(&u2).expect("the update of period P + 2");
        let s = snap(&w.store);
        assert_eq!((s.current, s.next), (c(2).root(), Some(c(3).root())), "{kind:?}");
        assert_eq!(s.finalized, plain(f(2) + 400));
        assert_eq!((period(&w.store), w.unfinal(), step(&w)), (P + 2, Some(s1()), None), "{kind:?}");

        // the whole walk: a finality update of period P + 2 gives the head
        let head = plain(f(2) + 600);
        let fin = finality(f(2) + 700, Some(&head), 512);
        let all = [up(), h.clone(), u2];
        assert_eq!(walk_from(fresh(), &all, &fin, None).expect("the walk").head, head, "{kind:?}");
        // the same over the bytes the program reads
        let (all, fin) = (through_cbor(&all.to_vec()), through_cbor(&fin));
        assert_eq!(walk_from(fresh(), &all, &fin, None).expect("the walk, from CBOR").head, head, "{kind:?}");

        // straight from that update to a finality update of period P + 2, signed by 342 of the committee the step brought
        let head = plain(f(2) + 200);
        let r = walk_from(fresh(), &[up(), h.clone()], &finality(f(2) + 300, Some(&head), 342), None).expect("the walk");
        assert_eq!(r.head, head, "{kind:?}");

        // a walk that ends inside period P + 1 needs no step: it is helios's own, whatever its finality update names
        let before = [up(), h];
        let head = plain(s1() + 200);
        assert_eq!(as_helios_alone("ends in the period without finality", &before, &finality(s1() + 300, Some(&head), 342)), head);
        let last = as_helios_alone("ends there, with nothing finalized since", &before, &finality(s1() + 100, Some(&fp()), 512));
        assert_eq!(last, stale(kind).filter(|x| x.beacon().slot > fp().beacon().slot).unwrap_or_else(fp), "{kind:?}");
    }
}

// 3. The head while the store holds a header taken without finality.
#[test]
fn while_the_store_holds_a_header_taken_without_finality_the_head_is_the_finality_updates_own() {
    let h = h1(Stale::Same, 342);
    let forced = h.attested_header();
    let before = [up(), h];
    // a finality update of period P + 2: its signature takes the step
    let at = f(2) + 100;
    let after = |fin: &FinalityUpdate<S>| {
        let mut w = fresh();
        for u in &before {
            w.update(u).unwrap();
        }
        let r = w.finality(fin);
        (r, w)
    };

    // The store holds the forced header when the finality update names nothing newer. The head is then the header the
    // finality update names, which helios read and checked; never the forced header because the store holds it.
    let named = |what: &str, finalized: LightClientHeader| {
        let fin = finality(at, Some(&finalized), 512);
        let (r, w) = after(&fin);
        r.unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(w.store.finalized_header, forced, "{what}: the store holds the forced header");
        assert_eq!(w.unfinal(), Some(s1()), "{what}");
        assert_eq!(GenericUpdate::from(&fin).finalized_header.as_ref(), Some(&finalized), "{what}: as helios read it");
        let r = walk_from(fresh(), &before, &fin, None).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(r.head, finalized, "{what}");
        assert_eq!(walk_from(fresh(), &before, &through_cbor(&fin), None).expect("the walk, from CBOR").head, finalized, "{what}, from CBOR");
    };
    named("the last finalized header, of period P", fp());
    named("a header of period P + 1, one slot before the forced one", plain(s1() - 1));
    named("the forced header, which the finality update shows final", forced.clone());
    let other = synth::header(era(), s1(), B256::repeat_byte(7));
    assert_ne!(other, forced);
    named("another header at the forced header's slot", other);
    named("the first slot past the anchor", plain(chain::ANCHOR_SLOT + 1));

    // a finalized header past the forced one: helios puts it in the store, and it is the head as it always was
    for (what, finalized) in [("one slot past the forced header", plain(s1() + 1)), ("a header of period P + 2", plain(f(2) + 50))] {
        let fin = finality(at, Some(&finalized), 512);
        let (r, w) = after(&fin);
        r.unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(w.store.finalized_header, finalized, "{what}");
        assert_eq!(walk_from(fresh(), &before, &fin, None).expect("the walk").head, finalized, "{what}");
    }

    // No head:
    let refused = |what: &str, fin: FinalityUpdate<S>, why: &str| {
        assert_eq!(walk_from(fresh(), &before, &fin, None).err().as_deref(), Some(why), "{what}");
        assert_eq!(walk_from(fresh(), &before, &through_cbor(&fin), None).err().as_deref(), Some(why), "{what}, from CBOR");
    };
    // the finality update names no finalized header: helios takes it, the store holds the forced header, nothing to read
    let none = finality(at, None, 512);
    let (r, w) = after(&none);
    r.expect("helios takes a finality update with no finalized header");
    assert_eq!(w.store.finalized_header, forced);
    assert!(GenericUpdate::from(&none).finalized_header.is_none());
    refused("no finalized header", none, NO_HEAD);
    // a finalized header whose branch does not lead to the attested state; one with no branch; another under the branch
    let good = finality(at, Some(&fp()), 512);
    refused("the finality branch bent", changed(&good, |v| flip(&mut v["finality_branch"][0])), FIN_WRONG_PROOF);
    let zero = Value::String(format!("{}", B256::ZERO));
    refused("no finality branch", changed(&good, |v| v["finality_branch"].as_array_mut().unwrap().iter_mut().for_each(|x| *x = zero.clone())), FIN_WRONG_PROOF);
    let swapped = serde_json::to_value(plain(s1() - 1)).unwrap();
    refused("another finalized header under the branch", changed(&good, |v| v["finalized_header"] = swapped), FIN_WRONG_PROOF);
    // a finalized header at the anchor's slot, or before it
    refused("a finalized header at the anchor's slot", finality(at, Some(&plain(chain::ANCHOR_SLOT)), 512), AT_ANCHOR);
    refused("a finalized header before the anchor", finality(at, Some(&plain(chain::ANCHOR_SLOT - 100)), 512), AT_ANCHOR);
    // fewer than two thirds
    refused("341 of 512", finality(at, Some(&fp()), 341), FIN_TWO_THIRDS);
    // a committee the store does not hold
    refused("signed three periods on", finality(f(3) + 100, Some(&fp()), 512), FIN_WRONG_PERIOD);
    refused("signed in period P + 2 by another committee", by(at, Some(&fp()), 512, c(6)).finality(), FIN_WRONG_SIGNATURE);
    refused("signed in period P + 2 by the committee of period P + 1", by(at, Some(&fp()), 512, c(1)).finality(), FIN_WRONG_SIGNATURE);
    // a header from before the forced one, signed in period P + 2: the step is taken, and helios has no use for it
    let last = fp();
    let mut m = by(s1() - 10, Some(&last), 512, c(2));
    (m.signature_slot, m.version) = (f(2) + 1, synth::version(chain::GLOAS, f(2) + 1));
    refused("attested before the forced header", m.finality(), "finality update: update not relevant");

    // A finalized header an update brought after the step is in the store, past the forced header: it is the head
    // whatever older header the finality update names, as it always was.
    let g1 = plain(f(1) + 800);
    let more = [before[0].clone(), before[1].clone(), update(f(2) + 40, Some(&g1), 512)];
    for finalized in [Some(&g1), Some(&fp()), Some(&forced), None] {
        assert_eq!(walk_from(fresh(), &more, &finality(at, finalized, 512), None).expect("the walk").head, g1);
    }
}

// 4. Fewer than two thirds.
#[test]
fn fewer_than_two_thirds_show_no_step_and_take_none() {
    let mut w = started();
    let was = whole(&w.store);
    let short = h1(Stale::Same, 341);
    // the 341 did sign: helios, which asks for one signer, verifies it
    assert_eq!(verify(&w.store, &short), Ok(()));
    assert_eq!(w.update(&short).err().as_deref(), Some(TWO_THIRDS));
    assert_eq!(whole(&w.store), was, "nothing changed");
    assert_eq!((w.unfinal(), step(&w)), (None, None));

    // a step held: an input signed in period P + 2 by 341 takes nothing
    let mut w = held(Stale::Same);
    let was = whole(&w.store);
    let short_update = update(f(2) + 500, Some(&plain(f(2) + 400)), 341);
    let short_fin = finality(f(2) + 700, Some(&plain(f(2) + 600)), 341);
    assert_eq!(w.update(&short_update).err().as_deref(), Some(TWO_THIRDS));
    assert_eq!(w.finality(&short_fin).err().as_deref(), Some(FIN_TWO_THIRDS));
    assert_eq!(whole(&w.store), was, "nothing changed");
    assert_eq!((w.unfinal(), step(&w)), (None, Some((P, s1(), c(2).root()))));
    // those 341 did sign too: against the store with the step taken, helios verifies both
    let mut v = held(Stale::Same);
    let bad = by(f(2) + 700, Some(&plain(f(2) + 600)), 512, c(6)).finality();
    assert_eq!(v.finality(&bad).err().as_deref(), Some(FIN_WRONG_SIGNATURE));
    assert_eq!(v.unfinal(), Some(s1()));
    assert_eq!(verify(&v.store, &short_update), Ok(()));
    assert_eq!(verify_fin(&v.store, &short_fin), Ok(()));

    // 342 take it
    w.update(&update(f(2) + 500, Some(&plain(f(2) + 400)), 342)).expect("342 of 512");
    assert_eq!((snap(&w.store).current, w.unfinal()), (c(2).root(), Some(s1())));
}

// 5. The wrong period.
#[test]
fn only_a_signature_of_the_first_period_helios_refuses_takes_a_step() {
    // nothing held: an input signed two periods ahead is refused as helios refuses it
    let mut w = started();
    let was = whole(&w.store);
    let stays = |w: &Walker, what: &str| {
        assert_eq!(whole(&w.store), was, "{what}");
        assert_eq!((w.unfinal(), step(w)), (None, None), "{what}");
    };
    let u2 = update(f(2) + 500, Some(&plain(f(2) + 400)), 512);
    assert_eq!(w.update(&u2).err().as_deref(), Some(WRONG_PERIOD));
    stays(&w, "an update of period P + 2");
    // a header of period P + 1 signed at the first slot of period P + 2, by that period's committee
    let late = by(f(2) - 1, Some(&fp()), 512, c(2)).update();
    assert_eq!(*late.signature_slot(), f(2));
    assert_eq!(w.update(&late).err().as_deref(), Some(WRONG_PERIOD));
    stays(&w, "signed two periods ahead");
    assert_eq!(w.finality(&finality(f(2) + 700, Some(&plain(f(2) + 600)), 512)).err().as_deref(), Some(FIN_WRONG_PERIOD));
    stays(&w, "a finality update of period P + 2");

    // a header of the store's own period, with no finality in it either: taken as helios takes it, and it shows no step
    let own = update(f(0) + 3000, Some(&fp()), 512);
    let mut alone = w.store.clone();
    helios(&mut alone, &own);
    w.update(&own).expect("an update of the store's own period");
    same(&w.store, &alone, "an update of the store's own period");
    assert_eq!((w.unfinal(), step(&w)), (None, None));
    assert_eq!((snap(&w.store).current, snap(&w.store).next, period(&w.store)), (c(0).root(), Some(c(1).root()), P));

    // a step held: an input signed three periods ahead is not one the step is for
    let mut w = held(Stale::Same);
    let was = whole(&w.store);
    assert_eq!(w.update(&update(f(3) + 300, Some(&plain(f(3) + 200)), 512)).err().as_deref(), Some(WRONG_PERIOD));
    assert_eq!(w.finality(&finality(f(3) + 300, Some(&plain(f(3) + 200)), 512)).err().as_deref(), Some(FIN_WRONG_PERIOD));
    assert_eq!(whole(&w.store), was, "nothing changed");
    assert_eq!((w.unfinal(), step(&w)), (None, Some((P, s1(), c(2).root()))));
    // signed in period P + 2 it is: also by a header of period P + 1, which then shows no step of its own
    w.update(&late).expect("a header of period P + 1 signed in period P + 2");
    let s = snap(&w.store);
    assert_eq!((s.current, s.next, period(&w.store)), (c(1).root(), Some(c(2).root()), P + 1));
    assert_eq!((w.unfinal(), step(&w)), (Some(s1()), None));

    // a store that knows no next committee takes no header of the next period
    let mut w = fresh();
    let was = whole(&w.store);
    assert_eq!(w.update(&h1(Stale::Zero, 512)).err().as_deref(), Some(WRONG_PERIOD));
    assert_eq!(whole(&w.store), was);
    // and the step that teaches it is for a signature of period P + 1, not of a later one
    w.update(&update(f(0) + 500, None, 342)).expect("an update of the anchor's period");
    let was = whole(&w.store);
    assert_eq!(step(&w), Some((P, f(0) + 500, c(1).root())));
    assert_eq!(w.update(&u2).err().as_deref(), Some(WRONG_PERIOD));
    assert_eq!(whole(&w.store), was);
    assert_eq!((w.unfinal(), step(&w)), (None, Some((P, f(0) + 500, c(1).root()))));
}

// A step is for the store its update was verified against.
#[test]
fn a_step_is_dropped_when_helios_moved_the_store() {
    // helios hands off itself. The step held was for the store of period P: it is not taken in period P + 1, even
    // when that store's next committee is the one the step was held under.
    let mut w = held(Stale::Same);
    let g1 = plain(f(1) + 800);
    let mut m = make(f(1) + 900, Some(&g1), 512);
    m.next = Some(c(1)); // period P + 2 has the committee of period P + 1 again
    let u1 = m.update();
    let mut alone = w.store.clone();
    helios(&mut alone, &u1);
    w.update(&u1).expect("helios's own handoff");
    same(&w.store, &alone, "helios's own handoff");
    let s = snap(&w.store);
    assert_eq!((s.current, s.next, period(&w.store)), (c(1).root(), Some(c(1).root()), P + 1));
    // an input signed in period P + 3, the first this store refuses
    let three = by(f(3) + 300, Some(&plain(f(3) + 200)), 512, c(2)).update();
    assert_eq!(w.update(&three).err().as_deref(), Some(WRONG_PERIOD));
    same(&w.store, &alone, "the step of period P is not taken in period P + 1");
    assert_eq!((w.unfinal(), step(&w)), (None, None));

    // helios learns the next committee itself. The step held would have taught another: it is dropped.
    let mut w = fresh();
    let mut m = make(f(0) + 450, None, 342);
    m.next = Some(c(6));
    w.update(&m.update()).expect("an update of the anchor's period that names another next committee");
    assert_eq!(step(&w), Some((P, f(0) + 450, c(6).root())));
    let mut alone = w.store.clone();
    helios(&mut alone, &up());
    w.update(&up()).expect("the update of period P, with finality");
    same(&w.store, &alone, "helios learns the next committee");
    assert_eq!(snap(&w.store).next, Some(c(1).root()));
    // an input signed in period P + 1 is checked under the committee helios learned
    let next = h1(Stale::Same, 342);
    helios(&mut alone, &next);
    w.update(&next).expect("an update of period P + 1, signed by the committee helios learned");
    same(&w.store, &alone, "the step that teaches is not taken");

    // The store moves inside its period (a newer finalized header of period P): the step is still for it.
    let mut w = held(Stale::Same);
    let newer = plain(f(0) + 2500);
    w.update(&update(f(0) + 3000, Some(&newer), 512)).expect("an update of period P with a newer finalized header");
    assert_eq!(w.store.finalized_header, newer);
    assert_eq!(step(&w), Some((P, s1(), c(2).root())));
    w.update(&update(f(2) + 500, Some(&plain(f(2) + 400)), 512)).expect("the update of period P + 2");
    assert_eq!((snap(&w.store).current, snap(&w.store).next, w.unfinal()), (c(2).root(), Some(c(3).root()), Some(s1())));
}

// 6. The next committee must be the one the attested state names.
#[test]
fn a_next_committee_that_is_not_in_the_attested_state_is_refused() {
    let mut w = started();
    let was = whole(&w.store);
    let good = h1(Stale::Same, 342);
    let other = serde_json::to_value(&c(6).keys).unwrap();
    let zero = serde_json::to_value(helios_consensus_core::types::SyncCommittee::<S>::default()).unwrap();

    // another committee under the branch of the real one
    let swapped = changed(&good, |v| v["next_sync_committee"] = other.clone());
    assert_eq!(w.update(&swapped).err().as_deref(), Some(WRONG_COMMITTEE));
    // one key of the committee changed for another committee's
    let one = changed(&good, |v| v["next_sync_committee"]["pubkeys"][511] = other["pubkeys"][0].clone());
    assert_eq!(w.update(&one).err().as_deref(), Some(WRONG_COMMITTEE));
    // the real committee under a branch with one hash changed
    let bent = changed(&good, |v| {
        let n = v["next_sync_committee_branch"].as_array().unwrap().len();
        v["next_sync_committee_branch"][n - 1] = Value::String(format!("{}", B256::repeat_byte(1)));
    });
    assert_eq!(w.update(&bent).err().as_deref(), Some(WRONG_COMMITTEE));
    // no committee under the real branch
    let none = changed(&good, |v| v["next_sync_committee"] = zero.clone());
    assert_eq!(w.update(&none).err().as_deref(), Some(WRONG_COMMITTEE));
    assert_eq!(whole(&w.store), was, "nothing changed");
    assert_eq!((w.unfinal(), step(&w)), (None, None));

    // an update that carries no next committee at all is taken as helios takes it, and shows no step
    let last = fp();
    let mut m = make(s1(), Some(&last), 342);
    m.next = None;
    let bare = m.update();
    let mut alone = w.store.clone();
    helios(&mut alone, &bare);
    w.update(&bare).expect("an update with no next committee");
    same(&w.store, &alone, "an update with no next committee");
    assert_eq!((w.unfinal(), step(&w)), (None, None));
    // so the walk stops at period P + 2 as helios alone does
    let u2 = update(f(2) + 500, Some(&plain(f(2) + 400)), 512);
    assert_eq!(w.update(&u2).err().as_deref(), Some(WRONG_PERIOD));
    same(&w.store, &alone, "nothing to take");

    // the update as the chain made it shows the step, and period P + 2 is reached
    w.update(&good).expect("the update of period P + 1");
    assert_eq!(step(&w), Some((P, s1(), c(2).root())));
    w.update(&u2).expect("the update of period P + 2");
    assert_eq!((snap(&w.store).current, snap(&w.store).next), (c(2).root(), Some(c(3).root())));
}

// 7. After the anchor: the next committee is learned without finality in the anchor's period.
#[test]
fn after_the_anchor_the_next_committee_is_learned_without_finality() {
    // an earlier finalized header, of the period before the anchor's; and none
    let old = plain(f(0) - 1000);
    for finalized in [Some(&old), None] {
        let learn = update(f(0) + 500, finalized, 342);
        let next = h1(Stale::Zero, 342);

        // helios alone takes the update and learns nothing from it, so it refuses every input of period P + 1, for good
        let mut alone = anchor();
        helios(&mut alone, &learn);
        assert_eq!(snap(&alone).next, None);
        assert_eq!(verify(&alone, &next).err().as_deref(), Some("invalid sync committee period"));

        // the walk takes the update as helios does, and holds the step it shows
        let mut w = fresh();
        w.update(&learn).expect("an update of the anchor's period");
        same(&w.store, &alone, "an update of the anchor's period without finality");
        assert_eq!((w.unfinal(), step(&w)), (None, Some((P, f(0) + 500, c(1).root()))));

        // The step itself, seen where an input signed in period P + 1 takes it and is then refused for its signature:
        // the next committee is the update's, and nothing else moved. No header is taken.
        let bad = by(s1() + 100, None, 512, c(6)).finality();
        assert_eq!(w.finality(&bad).err().as_deref(), Some(FIN_WRONG_SIGNATURE));
        let mut expect = alone.clone();
        expect.next_sync_committee = Some(c(1).keys.clone());
        same(&w.store, &expect, "the step");
        assert_eq!((w.unfinal(), step(&w)), (None, None));

        // From here helios checks an update of the period against the committee learned: one that names another next
        // committee, in its own state, is refused.
        let mut m = make(f(0) + 600, finalized, 512);
        m.next = Some(c(6));
        assert_eq!(verify(&anchor(), &m.update()), Ok(()), "a store that knows no next committee would take it");
        assert_eq!(w.update(&m.update()).err().as_deref(), Some(WRONG_COMMITTEE));
        // one that names the same is taken, and changes no committee
        w.update(&update(f(0) + 700, finalized, 512)).expect("the same next committee again");
        assert_eq!((snap(&w.store).current, snap(&w.store).next, step(&w)), (c(0).root(), Some(c(1).root()), None));
        // the committee learned is the one that signs period P + 1
        w.update(&next).expect("an update of period P + 1");
        assert_eq!((w.unfinal(), step(&w)), (None, Some((P, s1(), c(2).root()))));

        // the whole walk through two periods without finality: learn, hand off, then a head of period P + 2
        let head = plain(f(2) + 200);
        let r = walk_from(fresh(), &[learn.clone(), next], &finality(f(2) + 300, Some(&head), 512), None).expect("the walk");
        assert_eq!(r.head, head);
        // and one that ends in period P + 1: learn, then a head finalized in period P + 1
        let head = plain(s1() + 200);
        let r = walk_from(fresh(), &[learn], &finality(s1() + 300, Some(&head), 512), None).expect("the walk that ends in period P + 1");
        assert_eq!(r.head, head);
    }

    // fewer than two thirds show no step
    let mut w = fresh();
    let was = whole(&w.store);
    assert_eq!(w.update(&update(f(0) + 500, None, 341)).err().as_deref(), Some(TWO_THIRDS));
    assert_eq!(whole(&w.store), was);
    assert_eq!(step(&w), None);
    // a header of the anchor's period from before the anchor shows the step too, as helios itself allows with finality
    let mut w = fresh();
    assert!(f(0) + 10 < w.store.finalized_header.beacon().slot);
    w.update(&update(f(0) + 10, None, 342)).expect("a header before the anchor, of its period");
    assert_eq!(step(&w), Some((P, f(0) + 10, c(1).root())));
    w.update(&h1(Stale::Zero, 342)).expect("an update of period P + 1");
    assert_eq!(snap(&w.store).next, Some(c(1).root()));
    // a header of the period before the anchor's shows nothing: helios refuses it
    let mut m = make(f(0) - 10, None, 512);
    (m.next, m.signers, m.signature_slot, m.version) = (Some(c(1)), c(0), f(0) + 1, synth::version(chain::GLOAS, f(0) + 1));
    let mut w = fresh();
    assert_eq!(w.update(&m.update()).err().as_deref(), Some("update: update not relevant"));
    assert_eq!(whole(&w.store), was);
    assert_eq!(step(&w), None);
}

// Of several updates that show a step, the last one is kept.
#[test]
fn of_several_updates_that_show_a_step_the_last_is_kept() {
    // Two updates of the anchor's period, without finality, that name different next committees. The store knows none,
    // so helios takes both.
    let named = |slot: u64, next: &'static Committee| {
        let mut m = make(slot, None, 342);
        m.next = Some(next);
        m.update()
    };
    let (a, b) = (named(f(0) + 450, c(6)), named(f(0) + 500, c(1)));
    let signed_by = |signers: &'static Committee| by(s1(), None, 342, signers).update();
    // the real one last: the committee of period P + 1 is learned
    let mut w = fresh();
    w.update(&a).unwrap();
    w.update(&b).unwrap();
    assert_eq!(step(&w), Some((P, f(0) + 500, c(1).root())));
    w.update(&signed_by(c(1))).expect("signed by the committee the last update named");
    // the other one last: that one is learned, and the committee of period P + 1 is not one the store holds
    let mut w = fresh();
    w.update(&b).unwrap();
    w.update(&a).unwrap();
    assert_eq!(step(&w), Some((P, f(0) + 450, c(6).root())));
    assert_eq!(w.update(&signed_by(c(1))).err().as_deref(), Some(WRONG_SIGNATURE));
    assert_eq!(snap(&w.store).next, Some(c(6).root()));
    let mut w = fresh();
    w.update(&b).unwrap();
    w.update(&a).unwrap();
    w.update(&signed_by(c(6))).expect("signed by the committee the last update named");

    // Two updates of period P + 1, without finality, both signed by its committee: the header and the committee of
    // the last one are taken.
    let named = |slot: u64, next: &'static Committee| {
        let mut m = make(slot, None, 342);
        m.next = Some(next);
        m.update()
    };
    let (a, b) = (named(s1() + 50, c(6)), named(s1(), c(2)));
    let u2 = update(f(2) + 500, Some(&plain(f(2) + 400)), 512);
    let mut w = started();
    w.update(&a).unwrap();
    w.update(&b).unwrap();
    assert_eq!(step(&w), Some((P, s1(), c(2).root())));
    w.update(&u2).expect("the update of period P + 2");
    assert_eq!(w.unfinal(), Some(s1()));
    let mut w = started();
    w.update(&b).unwrap();
    w.update(&a).unwrap();
    assert_eq!(step(&w), Some((P, s1() + 50, c(6).root())));
    assert_eq!(w.update(&u2).err().as_deref(), Some(WRONG_SIGNATURE));
    assert_eq!((snap(&w.store).next, w.unfinal()), (Some(c(6).root()), Some(s1() + 50)));
    assert_eq!(w.store.finalized_header, a.attested_header());
}

// A committee learned without finality moves no header: at the build's real anchor there is still no head.
#[test]
fn a_committee_learned_without_finality_gives_no_head_at_the_anchor() {
    fn at<'a>(slot: u64, finalized: Option<&'a LightClientHeader>, signers: &'a Committee, next: &'a Committee) -> Make<'a> {
        Make { era: era(), slot, finalized, next: Some(next), signers, signed: 342, signature_slot: slot + 1, version: synth::version(chain::GLOAS, slot + 1) }
    }
    // a chain of its own from the slot of the build's real anchor
    let a = chain::ANCHOR_SLOT;
    let first = (a / 8192 + 1) * 8192;
    assert!(a + 101 < first);
    let now = first + 20 * 8192;
    let (b, root) = synth::bootstrap(era(), a, c(0));
    verify_bootstrap(&b, root, &schedule(chain::GLOAS, &[], 0)).expect("helios verifies the bootstrap of this chain");
    let start = || {
        let mut store = LightClientStore::<S>::default();
        apply_bootstrap(&mut store, &b);
        Walker::at(store, chain::GLOAS, &[], now)
    };
    let learn = at(a + 100, None, c(0), c(1)).update();
    let walk = |updates: &[Update<S>], finalized: Option<&LightClientHeader>| {
        walk_from(start(), updates, &at(first + 300, finalized, c(1), c(2)).finality(), None).map(|r| r.head)
    };
    let with = std::slice::from_ref(&learn);
    // without the update, helios refuses the finality update of the next period
    assert_eq!(walk(&[], None).err().as_deref(), Some(FIN_WRONG_PERIOD));
    // with it the committee is learned and the finality update is checked under it; the store still holds the anchor
    assert_eq!(walk(with, None).err().as_deref(), Some(AT_ANCHOR));
    assert_eq!(walk(with, Some(&plain(a))).err().as_deref(), Some(AT_ANCHOR));
    assert_eq!(walk(with, Some(&plain(a - 10))).err().as_deref(), Some(AT_ANCHOR));
    // a finalized header past the anchor is the head
    let head = plain(a + 50);
    assert_eq!(walk(with, Some(&head)), Ok(head.clone()));
}

// 8. Two periods in a row without finality.
#[test]
fn two_periods_in_a_row_without_finality_are_crossed_one_after_the_other() {
    let s2 = f(2) + 300;
    // the update of period P + 2 carries, as finalized, a header of period P + 1 past the first forced header; or none
    let between = plain(f(1) + 5000);
    for second in [Some(&between), None] {
        let ha = h1(Stale::Same, 342);
        let (first, h2) = (ha.attested_header(), update(s2, second, 342));
        let last = h2.attested_header();

        // the update of period P + 2 takes the first step, and shows the second
        let mut w = held(Stale::Same);
        w.update(&h2).expect("the update of period P + 2");
        let s = snap(&w.store);
        assert_eq!((s.current, s.next, period(&w.store)), (c(1).root(), Some(c(2).root()), P + 1));
        // helios then took its finalized header where it is past the forced one
        assert_eq!(&s.finalized, second.unwrap_or(&first));
        assert_eq!((w.unfinal(), step(&w)), (Some(s1()), Some((P + 1, s2, c(3).root()))));
        // an input signed in period P + 3 takes the second
        let head = plain(f(3) + 50);
        w.finality(&finality(f(3) + 100, Some(&head), 512)).expect("a finality update of period P + 3");
        let s = snap(&w.store);
        assert_eq!((s.current, w.unfinal(), step(&w)), (c(3).root(), Some(s2), None), "the last header taken without finality");
        assert_eq!(s.finalized, head);

        let all = [up(), ha, h2];
        let walk = |at: u64, finalized: Option<&LightClientHeader>| walk_from(fresh(), &all, &finality(at, finalized, 512), None).map(|r| r.head);
        // A finality update of period P + 3. Both steps are taken; a head past the second forced header is the store's.
        let at = f(3) + 100;
        assert_eq!(walk(at, Some(&head)), Ok(head.clone()));
        // The store holds the second forced header: the head is the header the finality update names, old or not.
        let old = fp();
        for named in [&between, &last, &first, &old] {
            assert_eq!(walk(at, Some(named)).as_ref(), Ok(named));
        }
        assert_eq!(walk(at, None).err().as_deref(), Some(NO_HEAD));

        // A finality update of period P + 2. Only the first step is taken.
        let at = s2 + 600;
        let head = plain(s2 + 500);
        assert_eq!(walk(at, Some(&head)), Ok(head.clone()));
        match second {
            // the store holds a finalized header past the first forced one: that is the head, as it always was
            Some(real) => {
                assert_eq!(walk(at, None).as_ref(), Ok(real));
                assert_eq!(walk(at, Some(&first)).as_ref(), Ok(real));
            }
            // the store holds the first forced header: the head is the finality update's own, or there is none
            None => {
                assert_eq!(walk(at, None).err().as_deref(), Some(NO_HEAD));
                assert_eq!(walk(at, Some(&first)).as_ref(), Ok(&first));
                assert_eq!(walk(at, Some(&fp())), Ok(fp()));
            }
        }
    }
}

// Where helios alone carries a walk through, the walk is helios's own: the first minutes of a sync period, with no
// update left out.
#[test]
fn a_walk_helios_alone_carries_through_is_helios_alone_in_every_step() {
    let g1 = plain(f(1) + 400);
    let u1 = update(f(1) + 500, Some(&g1), 512);
    let u2 = update(f(2) + 500, Some(&plain(f(2) + 400)), 512);
    // every period has finality
    let head = plain(f(2) + 600);
    assert_eq!(as_helios_alone("finality in every period", &[up(), u1.clone(), u2], &finality(f(2) + 700, Some(&head), 512)), head);
    // no update at all, and the anchor's period with an update that has no finality yet
    let head = plain(f(0) + 600);
    assert_eq!(as_helios_alone("no update", &[], &finality(f(0) + 700, Some(&head), 512)), head);
    for finalized in [Some(&plain(f(0) - 1000)), None] {
        let first = update(f(0) + 500, finalized, 342);
        assert_eq!(as_helios_alone("the anchor's period under way", &[first], &finality(f(0) + 700, Some(&head), 512)), head);
    }

    // Period P + 2 has just begun. Its update's finalized header is still of period P + 1 (or the node sends none):
    // the update shows a step, which no input needs.
    let fin8100 = plain(f(1) + 8100);
    for finalized in [Some(&fin8100), None] {
        let under_way = update(f(2) + 40, finalized, 512);
        let all = [up(), u1.clone(), under_way];
        let mut w = fresh();
        for u in &all {
            w.update(u).unwrap();
        }
        assert_eq!((w.unfinal(), step(&w)), (None, Some((P + 1, f(2) + 40, c(3).root()))));
        // what the store holds as finalized before the finality update
        let in_store = finalized.unwrap_or(&g1).clone();
        let cases = [
            ("the finality update attested after the period's update", finality(f(2) + 45, Some(&plain(f(1) + 8150)), 512), plain(f(1) + 8150)),
            ("attested at the same slot", finality(f(2) + 40, Some(&plain(f(1) + 8150)), 512), plain(f(1) + 8150)),
            ("attested before the period's update", finality(f(2) + 20, Some(&plain(f(1) + 8150)), 512), plain(f(1) + 8150)),
            ("attested in the period before", finality(f(1) + 8180, Some(&plain(f(1) + 8150)), 512), plain(f(1) + 8150)),
            ("naming an older finalized header than the store holds", finality(f(2) + 45, Some(&plain(f(1) + 300)), 512), in_store.clone()),
            ("naming none", finality(f(2) + 45, None, 512), in_store),
        ];
        for (what, fin, head) in cases {
            assert_eq!(as_helios_alone(what, &all, &fin), head, "{what}");
        }
    }
}

/// The walks above as the program's whole input (`GateInputs`), for a run of the real guest in the zkVM's executor.
/// The guest pins its anchor, so such a run needs a guest built with this chain's anchor in place of the build's:
/// that is done on a copy of the tree, outside this repository, and nothing of it ships. Here each walk is checked
/// natively against what it must give. With `GATE_SYNTH_OUT=<dir>` the test also writes one CBOR file per walk, the
/// anchor of this chain (`ANCHOR`: root and slot) and a `LIST` of what each walk must give: `ok` with the bytes the
/// `lc-check` guest commits (the head's slot, then its execution state root), or `refused` with the walk's message.
/// Only on the build that reads the earlier layout, where a head carries its own state root.
#[cfg(feature = "mainnet")]
#[test]
fn the_synthetic_walks_as_the_programs_input() {
    use crate::shared::GateInputs;
    use alloy_primitives::{Address, U256};
    use taxis_gate_core::{Burn, BurnInput};

    // the bootstrap `anchor()` starts every walk of this file from, and its root
    let start = || synth::bootstrap(era(), f(0) + 64, c(0));
    let root = start().1;
    let forced = h1(Stale::Same, 342).attested_header();
    let u1 = update(f(1) + 500, Some(&plain(f(1) + 400)), 512);
    let u2 = update(f(2) + 500, Some(&plain(f(2) + 400)), 512);
    let ok = |head: LightClientHeader| Ok::<LightClientHeader, String>(head);
    let no = |why: &str| Err::<LightClientHeader, String>(why.to_string());
    let walks: Vec<(&str, Vec<Update<S>>, FinalityUpdate<S>, Result<LightClientHeader, String>)> = vec![
        // helios alone carries these two
        ("finality-in-every-period", vec![up(), u1.clone()], finality(f(1) + 700, Some(&plain(f(1) + 600)), 512), ok(plain(f(1) + 600))),
        (
            "period-start-with-every-update",
            vec![up(), u1, update(f(2) + 40, Some(&plain(f(1) + 8100)), 512)],
            finality(f(2) + 45, Some(&plain(f(1) + 8150)), 512),
            ok(plain(f(1) + 8150)),
        ),
        // a period without finality: the step is taken by the next period's update, or by the finality update
        ("one-period-without-finality", vec![up(), h1(Stale::Zero, 342), u2], finality(f(2) + 700, Some(&plain(f(2) + 600)), 512), ok(plain(f(2) + 600))),
        ("step-taken-by-the-finality-update", vec![up(), h1(Stale::Same, 342)], finality(f(2) + 300, Some(&plain(f(2) + 200)), 342), ok(plain(f(2) + 200))),
        // the store still holds the header the step took: the head is the finality update's own
        ("head-older-than-the-forced-header", vec![up(), h1(Stale::Same, 342)], finality(f(2) + 100, Some(&fp()), 512), ok(fp())),
        ("head-the-forced-header-shown-final", vec![up(), h1(Stale::Same, 342)], finality(f(2) + 100, Some(&forced), 512), ok(forced.clone())),
        ("no-finalized-header-named", vec![up(), h1(Stale::Same, 342)], finality(f(2) + 100, None, 512), no(NO_HEAD)),
        // the anchor's period and the two after it without finality: learn, hand off, hand off
        (
            "learn-and-two-handoffs",
            vec![update(f(0) + 500, None, 342), h1(Stale::Zero, 342), update(f(2) + 300, None, 342)],
            finality(f(3) + 100, Some(&plain(f(3) + 50)), 512),
            ok(plain(f(3) + 50)),
        ),
        // refused as before
        ("under-two-thirds-where-the-step-is-needed", vec![up(), h1(Stale::Same, 342)], finality(f(2) + 100, Some(&fp()), 341), no(FIN_TWO_THIRDS)),
        ("no-update-of-the-period-without-finality", vec![up()], finality(f(2) + 100, Some(&fp()), 512), no(FIN_WRONG_PERIOD)),
    ];

    let dir = std::env::var("GATE_SYNTH_OUT").ok();
    let mut list = String::new();
    for (name, updates, fin, expect) in walks {
        let got = walk_from(fresh(), &updates, &fin, None).map(|r| r.head);
        assert_eq!(got, expect, "{name}");
        let line = match &got {
            Ok(head) => {
                let state_root = head.execution().expect("an earlier header carries its execution payload header").state_root();
                let public: Vec<u8> = head.beacon().slot.to_be_bytes().iter().chain(state_root.as_slice()).copied().collect();
                format!("{name} ok 0x{}", public.iter().map(|b| format!("{b:02x}")).collect::<String>())
            }
            Err(why) => format!("{name} refused {why}"),
        };
        println!("{line}");
        list.push_str(&line);
        list.push('\n');
        // the program's input: this walk from this chain's bootstrap, with the burn of a walk that proves none
        let input = GateInputs {
            bootstrap: start().0,
            updates,
            finality_update: fin,
            expected_current_slot: NOW,
            later_forks: vec![],
            fork_witness: None,
            execution_header: None,
            burn: Burn::V1(BurnInput {
                pool: Address::ZERO,
                seed: B256::ZERO,
                nonce: 0,
                balance: U256::ZERO,
                storage_root: B256::ZERO,
                code_hash: B256::ZERO,
                account_proof: vec![],
                storage_proof: vec![],
                redeem_key: B256::ZERO,
                signature: vec![0; 64],
            }),
        };
        let bytes = serde_cbor::to_vec(&input).expect("CBOR");
        let again: GateInputs = serde_cbor::from_slice(&bytes).expect("the input reads back");
        assert_eq!(walk_from(fresh(), &again.updates, &again.finality_update, None).map(|r| r.head), expect, "{name}, read back");
        if let Some(dir) = &dir {
            std::fs::write(format!("{dir}/{name}.cbor"), &bytes).expect("the walk's file");
        }
    }
    if let Some(dir) = &dir {
        std::fs::write(format!("{dir}/LIST"), list).expect("LIST");
        std::fs::write(format!("{dir}/ANCHOR"), format!("{root} {}\n", f(0) + 64)).expect("ANCHOR");
    }
}

/// The build that pins no Gloas: until a fork witness it takes only signatures under Fulu's version, in the earlier
/// layout; after one it reads Gloas. A handoff without finality follows the same rule on both sides.
#[cfg(feature = "mainnet")]
mod gloas {
    use super::*;
    use taxis_gate_core::{header_format_fits, Gloas};

    /// Gloas begins with period `P + 1`, at its first epoch (as mainnet's planned epoch 505,600 begins a period)
    const G: Gloas = Gloas { epoch: (P + 1) * 256, version: [7, 0, 0, 0] };
    /// for the last test: Gloas begins with period `P + 2`
    const G2: Gloas = Gloas { epoch: (P + 2) * 256, version: [7, 0, 0, 0] };

    /// the update of period `P + 1`, all of it after Gloas, with nothing finalized in it: a Gloas header at `s1()`,
    /// signed under Gloas's version, whose state names the committee of period `P + 2` and, as finalized, a header
    /// from before Gloas in the Gloas container
    fn handoff() -> Update<S> {
        let old = synth::upgraded(f(0) + 400, synth::any(f(0) + 400));
        let mut m = make(s1(), Some(&old), 342);
        (m.era, m.version) = (Era::Gloas, G.version);
        m.update()
    }

    /// the same header in the earlier layout, as a chain that never upgraded would make it, signed under `version`
    fn earlier(version: [u8; 4]) -> Update<S> {
        let last = fp();
        let mut m = make(s1(), Some(&last), 342);
        m.version = version;
        m.update()
    }

    /// an input of the Gloas era under `g`: as `make`, in the Gloas layout and under Gloas's version
    fn later<'a>(g: Gloas, slot: u64, finalized: Option<&'a LightClientHeader>, signed: usize) -> Make<'a> {
        let mut m = make(slot, finalized, signed);
        (m.era, m.version) = (Era::Gloas, g.version);
        m
    }

    /// the fork witness: a Gloas header of period `P + 1` before the handoff's, signed by that period's committee
    fn witness(before: u32) -> crate::shared::ForkWitness {
        synth::witness(before, G, s1() - 100, c(1), 342, s1() - 99, G.version)
    }

    #[test]
    fn this_build_pins_no_gloas() {
        assert_eq!(chain::GLOAS, None);
        assert_eq!(synth::version(None, s1() + 1), chain::BEFORE_GLOAS);
        assert_eq!(synth::version(Some(G), s1() + 1), G.version);
        assert!(G.epoch * 32 == f(1) && f(1) > chain::ANCHOR_SLOT);
        assert!(G2.epoch * 32 == f(2));
    }

    #[test]
    fn before_a_fork_witness_only_a_signature_under_the_version_before_gloas_is_taken() {
        let mut w = started();
        let was = whole(&w.store);
        assert_eq!(w.gloas, None);
        // the chain's own update of the period, in the Gloas layout under Gloas's version: refused
        assert_eq!(w.update(&handoff()).err().as_deref(), Some("update: invalid execution payload proof"));
        // a header in the earlier layout signed under Gloas's version, or any version but Fulu's: refused
        assert_eq!(w.update(&earlier(G.version)).err().as_deref(), Some(WRONG_SIGNATURE));
        assert_eq!(w.update(&earlier([5, 0, 0, 0])).err().as_deref(), Some(WRONG_SIGNATURE));
        assert_eq!(whole(&w.store), was, "nothing changed");
        assert_eq!((w.unfinal(), step(&w)), (None, None));
        // the whole walk with no witness, and with the witness placed after that update
        let head = synth::header(Era::Gloas, f(2) + 200, synth::any(1));
        let fin = later(G, f(2) + 300, Some(&head), 512).finality();
        assert_eq!(walk_from(fresh(), &[up(), handoff()], &fin, None).err().as_deref(), Some("update: invalid execution payload proof"));
        assert_eq!(walk_from(fresh(), &[up(), handoff()], &fin, Some(&witness(2))).err().as_deref(), Some("update: invalid execution payload proof"));

        // Under Fulu's version the same header is taken and shows the step, and an input of period P + 2 under Fulu's
        // version takes it: a walk that knows no Gloas takes Fulu's signatures at any slot.
        w.update(&earlier(chain::BEFORE_GLOAS)).expect("an update under the version before Gloas");
        assert_eq!((w.unfinal(), step(&w)), (None, Some((P, s1(), c(2).root()))));
        // an input of period P + 2 under Gloas's version takes the step and is refused for its layout
        let gloas_era = later(G, f(2) + 500, Some(&head), 512).update();
        let mut v = held(Stale::Same);
        assert_eq!(v.update(&gloas_era).err().as_deref(), Some("update: invalid execution payload proof"));
        assert_eq!(v.unfinal(), Some(s1()));
        w.update(&update(f(2) + 500, Some(&plain(f(2) + 400)), 512)).expect("the update of period P + 2, under the version before Gloas");
        assert_eq!((snap(&w.store).current, snap(&w.store).next, w.unfinal()), (c(2).root(), Some(c(3).root()), Some(s1())));
    }

    #[test]
    fn after_a_fork_witness_a_handoff_is_taken_in_the_gloas_layout() {
        let mut w = started();
        assert_eq!(w.learn(&witness(1)), Ok(G));
        assert_eq!(w.gloas, Some(G));
        // from here on the earlier layout and Fulu's version are refused for a header of the Gloas era
        assert_eq!(w.update(&earlier(chain::BEFORE_GLOAS)).err().as_deref(), Some("update: invalid execution payload proof"));
        assert_eq!(w.update(&earlier(G.version)).err().as_deref(), Some("update: invalid execution payload proof"));
        let old = synth::upgraded(f(0) + 400, synth::any(f(0) + 400));
        let mut m = make(s1(), Some(&old), 342);
        m.era = Era::Gloas;
        assert_eq!(w.update(&m.update()).err().as_deref(), Some(WRONG_SIGNATURE), "a Gloas header under Fulu's version");
        // fewer than two thirds
        assert_eq!(w.update(&later(G, s1(), None, 341).update()).err().as_deref(), Some(TWO_THIRDS));
        assert_eq!((w.unfinal(), step(&w)), (None, None));

        // the chain's own update shows the step, with a header in the Gloas layout
        let h = handoff();
        assert!(matches!(h, Update::Gloas(_)));
        w.update(&h).expect("the update of period P + 1, in the Gloas layout");
        assert_eq!((w.unfinal(), step(&w)), (None, Some((P, s1(), c(2).root()))));
        assert!(matches!(w.pending().unwrap().1, LightClientHeader::Gloas(_)));
        // a finality update of period P + 2 takes it
        let head = synth::header(Era::Gloas, f(2) + 200, synth::any(1));
        let fin = |finalized: Option<&LightClientHeader>| later(G, f(2) + 300, finalized, 512).finality();
        w.finality(&fin(Some(&head))).expect("a finality update of period P + 2");
        let s = snap(&w.store);
        assert_eq!((s.current, w.unfinal(), step(&w)), (c(2).root(), Some(s1()), None));
        assert_eq!(s.finalized, head);

        // the whole walk: the witness, the update, then a head of the Gloas era
        let all = [up(), h];
        let w1 = witness(1);
        let r = walk_from(fresh(), &all, &fin(Some(&head)), Some(&w1)).expect("the walk through Gloas");
        assert_eq!(r.head, head);
        assert_eq!((r.gloas, r.gloas_epoch()), (Some(G), G.epoch));
        assert!(header_format_fits(r.head.beacon().slot, r.gloas_epoch(), matches!(r.head, LightClientHeader::Gloas(_))));
        // over the bytes the program reads
        let r = walk_from(fresh(), &through_cbor(&all.to_vec()), &through_cbor(&fin(Some(&head))), Some(&through_cbor(&w1)))
            .expect("the walk through Gloas, from CBOR");
        assert_eq!(r.head, head);

        // While the store holds the header the step took, the head is the finality update's own. That header itself,
        // shown final:
        let forced = all[1].attested_header();
        let r = walk_from(fresh(), &all, &fin(Some(&forced)), Some(&w1)).expect("the walk");
        assert_eq!(r.head, forced);
        assert!(header_format_fits(r.head.beacon().slot, r.gloas_epoch(), matches!(r.head, LightClientHeader::Gloas(_))));
        // The last header finalized before Gloas, which a node sends in the Gloas container while nothing of the
        // Gloas era is final: the walk reaches it, and the program refuses it as the head for its format
        // (`program/src/main.rs`, `header_format_fits`).
        let r = walk_from(fresh(), &all, &fin(Some(&old)), Some(&w1)).expect("the walk");
        assert_eq!(r.head, old);
        assert!(matches!(r.head, LightClientHeader::Gloas(_)));
        assert!(!header_format_fits(r.head.beacon().slot, r.gloas_epoch(), true));
        // none
        assert_eq!(walk_from(fresh(), &all, &fin(None), Some(&w1)).err().as_deref(), Some(NO_HEAD));
    }

    #[test]
    fn a_fork_witness_takes_the_step_its_signature_needs() {
        // Gloas begins with period P + 2, and period P + 1, the last before it, finalized nothing. The witness is a
        // Gloas header of period P + 2, signed by that period's committee.
        let wit = |signed: usize| synth::witness(2, G2, f(2) + 100, c(2), signed, f(2) + 101, G2.version);
        // nothing held: the witness is signed by a committee the store does not hold
        let mut w = started();
        assert_eq!(w.learn(&wit(342)).err().as_deref(), Some("fork witness: invalid sync committee period"));
        // the step held: fewer than two thirds take nothing
        let mut w = held(Stale::Same);
        let was = whole(&w.store);
        assert_eq!(w.learn(&wit(341)).err().as_deref(), Some("the fork witness is signed by less than two thirds of its committee"));
        assert_eq!(whole(&w.store), was, "nothing changed");
        assert_eq!((w.unfinal(), step(&w), w.gloas), (None, Some((P, s1(), c(2).root())), None));
        // two thirds: the step is taken, and the witness is checked under the committee it brought
        assert_eq!(w.learn(&wit(342)), Ok(G2));
        let s = snap(&w.store);
        assert_eq!((s.current, s.next, period(&w.store)), (c(1).root(), Some(c(2).root()), P + 1));
        assert_eq!((w.unfinal(), step(&w), w.gloas), (Some(s1()), None, Some(G2)));

        // the whole walk: the last period before Gloas without finality, the witness, a head of the Gloas era
        let head = synth::header(Era::Gloas, f(2) + 200, synth::any(1));
        let fin = later(G2, f(2) + 300, Some(&head), 512).finality();
        let all = [up(), h1(Stale::Same, 342)];
        let r = walk_from(fresh(), &all, &fin, Some(&wit(342))).expect("the walk");
        assert_eq!((r.head, r.gloas), (head, Some(G2)));
        // without the witness the finality update is not read
        assert!(walk_from(fresh(), &all, &fin, None).is_err());

        // a witness of period P + 1 takes the step that teaches the committee of that period
        let mut w = fresh();
        w.update(&update(f(0) + 500, None, 342)).expect("an update of the anchor's period");
        assert_eq!(step(&w), Some((P, f(0) + 500, c(1).root())));
        assert_eq!(w.learn(&witness(1)), Ok(G));
        assert_eq!((snap(&w.store).next, w.unfinal(), step(&w)), (Some(c(1).root()), None, None));
    }
}
