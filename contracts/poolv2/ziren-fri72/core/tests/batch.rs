//! The batch program (`fri72_core::prove_batch`) on real garnish packets: the id of a batch is the one `DualMode.idFor`
//! gives for the fold of its leaves and depends on nothing else; a batch with any refused packet has no id.

mod common;

use fri72_core::garnish::Reject;
use fri72_core::{batch_id, fold, leaf_hash, node_hash, profile, prove_batch, BatchContext, Spend, SpendRefused};

fn ctx() -> BatchContext {
    BatchContext { chain_id: 31337, verifier_addr: [0x11; 20], pool_addr: [0x22; 20] }
}

fn h(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).expect("32 bytes of hex");
    out
}

fn spends(jobs: &[common::Job]) -> Vec<Spend<'_>> {
    jobs.iter().map(|j| Spend { pub_words: j.pub_words, packet: &j.packet }).collect()
}

/// Known answers made with cast alone from the fixture files, not with this crate:
///   leaf i = `cast keccak 0x00<job-i.pub>`; root = keccak(0x01 ‖ keccak(0x01 ‖ l0 ‖ l1) ‖ keccak(0x01 ‖ l2 ‖ l2));
///   id = `cast keccak $(cast abi-encode 'f(bytes32,uint256,address,address,uint256,bytes32)'
///        $(cast keccak Tacit/PoolV2/FRI72/v2) 31337 0x1111…1111 0x2222…2222 <count> <root>)`.
#[test]
fn a_batch_of_the_real_packets_has_the_id_dualmode_computes() {
    let jobs: Vec<common::Job> = (0..3).map(common::job).collect();
    let result = prove_batch(&ctx(), &spends(&jobs)).expect("the real packets verify");
    assert_eq!(
        result.leaves,
        [
            h("9ab7ccb53b6cf79b5609d5ec56c84b5a0aea57ef5fe21edd48acec5c25111994"),
            h("d6ffd358f9dd87ac6240a2d029a7988f1ecc65427fc515615cb91a90dbf8b21d"),
            h("fa4582c107d97dd61733502e5305de9fde7b7d3e459f8cd3e2ba530e630f6d88"),
        ]
    );
    assert_eq!(result.root, h("8e0f2c968fdbf57a2ba3c23997d751fe60cdb691270e91482b010e6cfba9f166"));
    assert_eq!(result.id, h("a0b272a47bc63d8f7f315da0299979759e1cfd6320af8a10306f003f0346863a"));
    assert_eq!(result.pubs, jobs.iter().map(|j| j.pub_words).collect::<Vec<_>>());

    // A batch of one: the root is the leaf.
    let one = prove_batch(&ctx(), &spends(&jobs[..1])).unwrap();
    assert_eq!(one.root, one.leaves[0]);
    assert_eq!(one.id, h("c8a13f2bc4014d566f40aa3e69ca9cf5761672d16e67e31706b286be03df7a27"));
}

#[test]
fn the_id_is_deterministic_and_binds_the_order_the_count_and_the_context() {
    let jobs: Vec<common::Job> = (0..3).map(common::job).collect();
    let all = spends(&jobs);
    let id = prove_batch(&ctx(), &all).unwrap().id;
    assert_eq!(prove_batch(&ctx(), &all).unwrap().id, id, "the same batch gives the same id");

    let l: Vec<[u8; 32]> = jobs.iter().map(|j| leaf_hash(&j.pub_words)).collect();
    let root = node_hash(&node_hash(&l[0], &l[1]), &node_hash(&l[2], &l[2]));
    assert_eq!(fold(&l), root);
    assert_eq!(id, batch_id(&profile(), 31337, &[0x11; 20], &[0x22; 20], 3, &root));

    let mut ids = vec![id];
    let swapped = [all[1], all[0], all[2]];
    ids.push(prove_batch(&ctx(), &swapped).unwrap().id);
    ids.push(prove_batch(&ctx(), &all[..2]).unwrap().id);
    ids.push(prove_batch(&BatchContext { chain_id: 1, ..ctx() }, &all).unwrap().id);
    ids.push(prove_batch(&BatchContext { verifier_addr: [0x12; 20], ..ctx() }, &all).unwrap().id);
    ids.push(prove_batch(&BatchContext { pool_addr: [0x23; 20], ..ctx() }, &all).unwrap().id);
    // the id the witness program (profile v1) would have given the same leaves
    ids.push(batch_id(&h("5f75fb01557067beb35bfca0e2c6747aebcdb4dcf1d99eda0a5d0c84e944368d"), 31337, &[0x11; 20], &[0x22; 20], 3, &root));
    for a in 0..ids.len() {
        for b in a + 1..ids.len() {
            assert_ne!(ids[a], ids[b], "ids {a} and {b}");
        }
    }
}

#[test]
fn a_refused_packet_anywhere_fails_the_whole_batch() {
    let jobs: Vec<common::Job> = (0..3).map(common::job).collect();
    let good = spends(&jobs);
    let mut damaged = jobs[1].packet.clone();
    damaged[20_000] ^= 0x10;
    let longer = [jobs[2].packet.as_slice(), &[0u8]].concat();
    let shorter = &jobs[0].packet[..jobs[0].packet.len() - 1];
    for at in 0..3 {
        let mut batch = good.clone();
        batch[at] = Spend { pub_words: jobs[1].pub_words, packet: &damaged };
        let refused = prove_batch(&ctx(), &batch).unwrap_err();
        assert_eq!(refused.index, at);
    }
    // an extra byte, a missing byte, an empty packet, another spend's packet, a changed public word
    let cases: [(Spend, Option<Reject>); 5] = [
        (Spend { pub_words: jobs[2].pub_words, packet: &longer }, Some(Reject::Length)),
        (Spend { pub_words: jobs[0].pub_words, packet: shorter }, None),
        (Spend { pub_words: jobs[0].pub_words, packet: &[] }, None),
        (Spend { pub_words: jobs[0].pub_words, packet: &jobs[1].packet }, Some(Reject::Quotient)),
        (
            Spend {
                pub_words: {
                    let mut w = jobs[0].pub_words;
                    w[7][31] ^= 1; // extHash
                    w
                },
                packet: &jobs[0].packet,
            },
            Some(Reject::Quotient),
        ),
    ];
    for (i, (bad, reject)) in cases.into_iter().enumerate() {
        let refused = prove_batch(&ctx(), &[good[0], good[1], bad]).unwrap_err();
        assert_eq!(refused.index, 2, "case {i}");
        if let Some(reject) = reject {
            assert_eq!(refused, SpendRefused { index: 2, reject }, "case {i}");
        }
    }
    // a public word that is not a field element is refused by the verifier too (the codec refuses it earlier)
    let mut w = jobs[0].pub_words;
    w[0] = [0xff; 32];
    let refused = prove_batch(&ctx(), &[Spend { pub_words: w, packet: &jobs[0].packet }]).unwrap_err();
    assert_eq!(refused, SpendRefused { index: 0, reject: Reject::NonCanonical });
}

#[test]
fn the_same_spend_may_fill_a_batch() {
    // `Settlement.t.sol::testMaxDepthAndReplay` publishes one leaf 256 times and relies on ShieldedPoolV2's `spent`
    // mapping, not on the batch, to stop a second use: the batch program must not refuse a repeated spend.
    let job = common::job(0);
    let batch = vec![Spend { pub_words: job.pub_words, packet: &job.packet }; 256];
    let result = prove_batch(&ctx(), &batch).unwrap();
    assert_eq!(result.leaves.len(), 256);
    assert_eq!(result.root, fold(&vec![leaf_hash(&job.pub_words); 256]));
}

#[test]
#[should_panic]
fn an_empty_batch_is_not_a_batch() {
    let _ = prove_batch(&ctx(), &[]);
}
