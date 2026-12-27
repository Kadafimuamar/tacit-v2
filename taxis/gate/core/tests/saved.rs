//! The program's input as a file (`taxis_gate_core::saved`): inputs built over the real node proofs the kind tests use
//! (`fixtures/burn.json`, kind 1, and `fixtures/burn2.json`, kind 2) and a real mainnet header
//! (`fixtures/header-mainnet.hex`) are saved, read back with no node, and replayed. The verdict is the one from before
//! the save, the bytes the program would read are the same, the file holds no secret, and a cut or edited file is
//! refused.
//!
//! What is replayed here is what the program does after its light client (`saved::replay`). The light client's own three
//! inputs are stand-ins below: this crate has no light client, and the host replays that part with the program's code.
//!
//! Needs the feature the host builds with: `cargo test --features saved`.
#![cfg(feature = "saved")]
use alloy_primitives::{hex, keccak256, Address, Bytes, B256, U256};
use k256::schnorr::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::str::FromStr;
use taxis_gate_core::saved::{load, replay, save, Finalized, Inputs, Stop, FILE_TAG};
use taxis_gate_core::*;

const VERSION: u16 = 1;
const HORIZON: u64 = 1_893_456_000; // 2030-01-01 00:00:00 UTC
/// the Gloas epoch a build pins (Sepolia's)
const GLOAS: u64 = 353_024;
const SLOT_BEFORE: u64 = GLOAS * SLOTS_PER_EPOCH - 64;
const SLOT_GLOAS: u64 = GLOAS * SLOTS_PER_EPOCH + 96;

/// the kind 1 redeemer's secret, as `tests/burn.rs` has it
fn key_secret() -> [u8; 32] {
    Sha256::digest(b"tacit-taxis gate test redeemer").into()
}

/// the kind 2 redeemer's secret `r`, as `tests/burn_v2.rs` has it
fn preimage() -> [u8; 32] {
    Sha256::digest(b"tacit-taxis gate test redeemer v2 secret").into()
}

/// a stand-in for one of the light client's inputs (a bootstrap, an update, the finality update)
#[derive(Serialize, Deserialize)]
struct LightClient {
    slot: u64,
    root: B256,
    branch: Vec<B256>,
    signature: Bytes,
}

fn light_client(slot: u64) -> LightClient {
    LightClient {
        slot,
        root: keccak256(slot.to_le_bytes()),
        branch: (0..6u8).map(|i| keccak256([i, slot as u8])).collect(),
        signature: Bytes::from(vec![slot as u8; 96]),
    }
}

/// The program's input, field for field and in the order `GateInputs` has them (`taxis/gate/program/src/shared.rs`).
#[derive(Serialize, Deserialize)]
struct GateInputs {
    bootstrap: LightClient,
    updates: Vec<LightClient>,
    finality_update: LightClient,
    expected_current_slot: u64,
    #[serde(default)]
    later_forks: Vec<LaterFork>,
    execution_header: Option<Bytes>,
    burn: Burn,
}

impl Inputs for GateInputs {
    fn execution_header(&self) -> Option<&[u8]> {
        self.execution_header.as_ref().map(|h| &h[..])
    }
    fn burn(&self) -> &Burn {
        &self.burn
    }
    fn burn_mut(&mut self) -> &mut Burn {
        &mut self.burn
    }
}

/// a fixture's proof of the pool's account and its slot, whichever kind it holds
struct Proof {
    root: B256,
    chain: u64,
    pool: Address,
    seed: B256,
    nonce: u64,
    balance: U256,
    storage_root: B256,
    code_hash: B256,
    account_proof: Vec<Bytes>,
    storage_proof: Vec<Bytes>,
    /// what the slot holds
    value: B256,
}

fn proof(json: &str) -> Proof {
    let j: serde_json::Value = serde_json::from_str(json).unwrap();
    let s = |v: &serde_json::Value| v.as_str().unwrap().to_string();
    let b256 = |v: &serde_json::Value| B256::from_str(&s(v)).unwrap();
    let u = |v: &serde_json::Value| U256::from_str(&s(v)).unwrap();
    let list = |v: &serde_json::Value| v.as_array().unwrap().iter().map(|x| Bytes::from_str(&s(x)).unwrap()).collect::<Vec<_>>();
    let p = &j["proof"];
    let seed = b256(&j["seed"]);
    let st = &p["storageProof"][0];
    assert_eq!(b256(&st["key"]), redeem_key_slot(seed), "the fixture proves the gate's slot");
    Proof {
        root: b256(&j["stateRoot"]),
        chain: j["chainId"].as_u64().unwrap(),
        pool: Address::from_str(&s(&j["pool"])).unwrap(),
        seed,
        nonce: u64::from_str_radix(s(&p["nonce"]).trim_start_matches("0x"), 16).unwrap(),
        balance: u(&p["balance"]),
        storage_root: b256(&p["storageHash"]),
        code_hash: b256(&p["codeHash"]),
        account_proof: list(&p["accountProof"]),
        storage_proof: list(&st["proof"]),
        value: B256::from(u(&st["value"]).to_be_bytes::<32>()),
    }
}

/// The kind 1 burn over a proof as the host's `read_burn` makes it (`taxis/gate/burn/src/lib.rs`): the signature of the
/// opening message by the redeemer's key, with the sha256 of the secret's hex as auxiliary bytes. The hex is spelled out
/// here, apart from the crate's own, so `Burn::opened` is checked to make the same signature.
fn v1(p: &Proof) -> Burn {
    let secret = key_secret();
    let key = SigningKey::from_bytes(&secret).unwrap();
    assert_eq!(key.verifying_key().to_bytes()[..], p.value[..], "the fixture's slot holds this key");
    let spelled: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let aux: [u8; 32] = Sha256::digest(spelled.as_bytes()).into();
    let sig = key.sign_prehash_with_aux_rand(&open_message(&statement(p.chain, p.pool, p.seed)), &aux).unwrap();
    Burn::V1(BurnInput {
        pool: p.pool,
        seed: p.seed,
        nonce: p.nonce,
        balance: p.balance,
        storage_root: p.storage_root,
        code_hash: p.code_hash,
        account_proof: p.account_proof.clone(),
        storage_proof: p.storage_proof.clone(),
        redeem_key: p.value,
        signature: sig.to_bytes().to_vec(),
    })
}

/// the kind 2 burn over a proof, with the fixture's `r` and the version and horizon the fixture was made for
fn v2(p: &Proof) -> Burn {
    Burn::V2(BurnInputV2 {
        pool: p.pool,
        seed: p.seed,
        lock_version: VERSION,
        horizon: HORIZON,
        nonce: p.nonce,
        balance: p.balance,
        storage_root: p.storage_root,
        code_hash: p.code_hash,
        account_proof: p.account_proof.clone(),
        storage_proof: p.storage_proof.clone(),
        redeem_key: p.value,
        preimage: B256::from(preimage()),
    })
}

/// The mainnet header of `tests/header.rs` with `root` as its state root, and its hash: the header of a block whose
/// state is the fixture's.
fn header_with(root: B256) -> (Bytes, B256) {
    let mut raw = hex::decode(include_str!("fixtures/header-mainnet.hex").trim()).unwrap();
    let mut rest = &raw[..];
    alloy_rlp::Header::decode(&mut rest).unwrap();
    for _ in 0..3 {
        let item = alloy_rlp::Header::decode(&mut rest).unwrap();
        rest = &rest[item.payload_length..];
    }
    assert_eq!(alloy_rlp::Header::decode(&mut rest).unwrap().payload_length, 32);
    let at = raw.len() - rest.len();
    raw[at..at + 32].copy_from_slice(root.as_slice());
    let hash = keccak256(&raw);
    assert_eq!(execution_state_root(&raw, hash), Some(root));
    (raw.into(), hash)
}

/// inputs the program accepts, the header the light client reached for them, and the redeemer's secret
struct Case {
    name: &'static str,
    chain: u64,
    secret: [u8; 32],
    /// the fixture's state root
    root: B256,
    head: Finalized,
    inputs: GateInputs,
    /// the statement the program commits
    s: Vec<u8>,
}

/// `kind` 1 or 2, under a Gloas header (the state root through the execution header) or an earlier one (in the header)
fn case(kind: u8, gloas: bool) -> Case {
    let p = proof(if kind == 1 { include_str!("fixtures/burn.json") } else { include_str!("fixtures/burn2.json") });
    let (burn, secret, s) = if kind == 1 {
        (v1(&p), key_secret(), statement(p.chain, p.pool, p.seed))
    } else {
        (v2(&p), preimage(), statement_v2(p.chain, p.pool, p.seed, VERSION, HORIZON))
    };
    let (execution_header, head) = if gloas {
        let (raw, hash) = header_with(p.root);
        (Some(raw), Finalized::Gloas { slot: SLOT_GLOAS, execution_block_hash: hash })
    } else {
        (None, Finalized::Payload { slot: SLOT_BEFORE, state_root: p.root })
    };
    let slot = if gloas { SLOT_GLOAS } else { SLOT_BEFORE };
    Case {
        name: match (kind, gloas) {
            (1, true) => "kind 1, Gloas header",
            (1, false) => "kind 1, earlier header",
            (_, true) => "kind 2, Gloas header",
            (_, false) => "kind 2, earlier header",
        },
        chain: p.chain,
        secret,
        root: p.root,
        head,
        inputs: GateInputs {
            bootstrap: light_client(slot - 8192),
            updates: vec![light_client(slot - 8000), light_client(slot - 100)],
            finality_update: light_client(slot),
            expected_current_slot: slot + 70,
            later_forks: if gloas { vec![LaterFork { epoch: GLOAS + 1, version: [9, 0, 0, 0] }] } else { vec![] },
            execution_header,
            burn,
        },
        s,
    }
}

fn cases() -> Vec<Case> {
    vec![case(1, true), case(1, false), case(2, true), case(2, false)]
}

fn cbor<T: Serialize>(v: &T) -> Vec<u8> {
    serde_cbor::to_vec(v).unwrap()
}

/// The file for a body, written here from the layout in `saved.rs`'s header, apart from the crate's own writer:
/// the tag, the chain, the body's length, the body, the sha256 of all before.
fn file_of(chain: u64, body: &[u8]) -> Vec<u8> {
    let mut f = b"tacit-taxis/gate-inputs/v1\n".to_vec();
    f.extend_from_slice(&chain.to_le_bytes());
    f.extend_from_slice(&(body.len() as u64).to_le_bytes());
    f.extend_from_slice(body);
    let sum = Sha256::digest(&f);
    f.extend_from_slice(&sum);
    f
}

fn body_of(file: &[u8]) -> &[u8] {
    &file[FILE_TAG.len() + 16..file.len() - 32]
}

/// the file of `c` after `edit` changed its inputs, with the sum made again: what someone who edits a file by hand can make
fn edited(c: &Case, edit: impl FnOnce(&mut GateInputs)) -> Vec<u8> {
    let file = save(c.chain, GLOAS, &c.head, &c.inputs).unwrap();
    let mut inputs: GateInputs = serde_cbor::from_slice(body_of(&file)).unwrap();
    edit(&mut inputs);
    file_of(c.chain, &cbor(&inputs))
}

/// what a run from `file` ends in: the file is read with the secret, then replayed under `head`
fn run(c: &Case, head: &Finalized, file: &[u8]) -> Result<Vec<u8>, Stop> {
    let inputs: GateInputs = load(c.chain, file, &c.secret)?;
    replay(c.chain, GLOAS, head, &inputs)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// the two parts of a burn's proofs, whichever kind
fn proofs(b: &mut Burn) -> (&mut Vec<Bytes>, &mut Vec<Bytes>) {
    match b {
        Burn::V1(b) => (&mut b.account_proof, &mut b.storage_proof),
        Burn::V2(b) => (&mut b.account_proof, &mut b.storage_proof),
    }
}

/// `node` with its last byte changed
fn changed(node: &Bytes) -> Bytes {
    let mut v = node.to_vec();
    *v.last_mut().unwrap() ^= 1;
    v.into()
}

#[test]
fn a_saved_file_read_with_no_node_gives_the_programs_input_and_the_same_verdict() {
    for c in cases() {
        // before: the inputs as the host has them after it fetched them, and the bytes the program would read
        let before = replay(c.chain, GLOAS, &c.head, &c.inputs);
        assert_eq!(before, Ok(c.s.clone()), "{}", c.name);
        let direct = cbor(&c.inputs);

        let file = save(c.chain, GLOAS, &c.head, &c.inputs).expect(c.name);
        // the file is laid out as `saved.rs` says, around the inputs with the burn's secret blank
        let mut blank: GateInputs = serde_cbor::from_slice(&direct).unwrap();
        blank.burn = c.inputs.burn.sealed();
        assert_eq!(file, file_of(c.chain, &cbor(&blank)), "{}", c.name);

        // after: from the file and the redeemer's secret alone
        let back: GateInputs = load(c.chain, &file, &c.secret).expect(c.name);
        assert_eq!(replay(c.chain, GLOAS, &c.head, &back), before, "{}", c.name);
        assert_eq!(cbor(&back), direct, "{}: the program reads the same bytes", c.name);
    }
}

#[test]
fn a_reloaded_file_is_refused_wherever_the_inputs_were() {
    for c in cases() {
        let file = save(c.chain, GLOAS, &c.head, &c.inputs).unwrap();
        let back: GateInputs = load(c.chain, &file, &c.secret).unwrap();
        let other_block = Finalized::Gloas { slot: SLOT_GLOAS, execution_block_hash: B256::repeat_byte(7) };
        let other_state = Finalized::Payload { slot: SLOT_BEFORE, state_root: B256::repeat_byte(7) };
        // a header read in the format its slot does not have: the fixture's own root, in the wrong format for the slot
        let wrong_format = Finalized::Payload { slot: SLOT_GLOAS, state_root: c.root };
        for (head, verdict) in [
            (other_block, Stop::ExecutionHeader),
            (other_state, Stop::Burn(Refused::Account)),
            (wrong_format, Stop::Format),
        ] {
            assert_eq!(replay(c.chain, GLOAS, &head, &c.inputs), Err(verdict), "{}", c.name);
            assert_eq!(replay(c.chain, GLOAS, &head, &back), replay(c.chain, GLOAS, &head, &c.inputs), "{}", c.name);
        }
        // and for another chain: the statement names it
        assert!(replay(c.chain + 1, GLOAS, &c.head, &c.inputs).is_err(), "{}", c.name);
        assert_eq!(replay(c.chain + 1, GLOAS, &c.head, &back), replay(c.chain + 1, GLOAS, &c.head, &c.inputs), "{}", c.name);
    }
}

#[test]
fn nothing_is_saved_unless_the_program_accepts_it_under_the_finalized_head() {
    for mut c in cases() {
        let saves = |c: &Case, head: &Finalized| save(c.chain, GLOAS, head, &c.inputs).map(|_| ());
        assert_eq!(saves(&c, &c.head), Ok(()), "{}", c.name);

        // a finalized head whose state is not the one the proofs are for, as one from before the burn is
        let earlier = Finalized::Payload { slot: SLOT_BEFORE, state_root: B256::repeat_byte(3) };
        assert_eq!(saves(&c, &earlier), Err(Stop::Burn(Refused::Account)), "{}", c.name);
        let (raw, hash) = header_with(B256::repeat_byte(3));
        let kept = c.inputs.execution_header.replace(raw);
        let earlier = Finalized::Gloas { slot: SLOT_GLOAS, execution_block_hash: hash };
        assert_eq!(saves(&c, &earlier), Err(Stop::Burn(Refused::Account)), "{}", c.name);
        c.inputs.execution_header = kept;

        // a Gloas head with no execution header, or with the header of another block
        let gloas = Finalized::Gloas { slot: SLOT_GLOAS, execution_block_hash: header_with(c.root).1 };
        let kept = c.inputs.execution_header.take();
        assert_eq!(saves(&c, &gloas), Err(Stop::ExecutionHeader), "{}", c.name);
        c.inputs.execution_header = Some(header_with(B256::repeat_byte(3)).0);
        assert_eq!(saves(&c, &gloas), Err(Stop::ExecutionHeader), "{}", c.name);
        c.inputs.execution_header = kept;

        // the slot as it is before the burn: empty
        let burn = c.inputs.burn.clone();
        match &mut c.inputs.burn {
            Burn::V1(b) => b.redeem_key = B256::ZERO,
            Burn::V2(b) => b.redeem_key = B256::ZERO,
        }
        assert_eq!(saves(&c, &c.head), Err(Stop::Burn(Refused::NoBurn)), "{}", c.name);
        c.inputs.burn = burn.clone();

        // a storage proof that does not reach the slot
        proofs(&mut c.inputs.burn).1.pop();
        assert_eq!(saves(&c, &c.head), Err(Stop::Burn(Refused::Storage)), "{}", c.name);
        c.inputs.burn = burn.clone();

        // inputs that hold no secret (what a file holds): there is nothing the program would accept
        c.inputs.burn = burn.sealed();
        let no_secret = if matches!(burn, Burn::V1(_)) { Refused::Signature } else { Refused::Preimage };
        assert_eq!(saves(&c, &c.head), Err(Stop::Burn(no_secret)), "{}", c.name);
    }
}

#[test]
fn the_file_holds_no_secret_and_opens_nothing_without_it() {
    for c in cases() {
        let direct = cbor(&c.inputs);
        let file = save(c.chain, GLOAS, &c.head, &c.inputs).unwrap();
        // the secret as the program's input carries it: there before the save, not in the file
        let carried = match &c.inputs.burn {
            Burn::V1(b) => cbor(&b.signature),
            Burn::V2(b) => cbor(&b.preimage),
        };
        assert!(carried.len() > 32, "{}", c.name);
        assert!(contains(&direct, &carried), "{}: the program's input holds the secret", c.name);
        assert!(!contains(&file, &carried), "{}: the file does not", c.name);
        // nor the redeemer's 32 bytes themselves, raw or as hex (kind 2's are the secret the input carries; kind 1's key
        // is never in the input)
        assert_eq!(contains(&direct, &c.secret), matches!(c.inputs.burn, Burn::V2(_)), "{}", c.name);
        assert!(!contains(&file, &c.secret), "{}", c.name);
        assert!(!contains(&file, hex::encode(c.secret).as_bytes()), "{}", c.name);

        // the file's inputs as they are, with no secret put in: refused
        let blank: GateInputs = serde_cbor::from_slice(body_of(&file)).unwrap();
        assert_eq!(cbor(&blank.burn), cbor(&c.inputs.burn.sealed()), "{}", c.name);
        let no_secret = if matches!(blank.burn, Burn::V1(_)) { Refused::Signature } else { Refused::Preimage };
        assert_eq!(replay(c.chain, GLOAS, &c.head, &blank), Err(Stop::Burn(no_secret)), "{}", c.name);

        // another secret is not this burn's
        let other: [u8; 32] = Sha256::digest(b"someone else").into();
        let refused = match load::<GateInputs>(c.chain, &file, &other) {
            Err(e) => e,
            Ok(_) => panic!("{}: read with another secret", c.name),
        };
        let not_the_key = if matches!(blank.burn, Burn::V1(_)) { Refused::Signature } else { Refused::Preimage };
        assert_eq!(refused, Stop::Burn(not_the_key), "{}", c.name);
    }
}

#[test]
fn a_cut_file_is_refused() {
    for c in cases() {
        let file = save(c.chain, GLOAS, &c.head, &c.inputs).unwrap();
        let read = |bytes: &[u8]| load::<GateInputs>(c.chain, bytes, &c.secret).map(|_| ());
        assert_eq!(read(&file), Ok(()));
        for n in 0..file.len() {
            let want = if n < FILE_TAG.len() { Stop::Tag } else { Stop::Length };
            assert_eq!(read(&file[..n]), Err(want), "{}: cut to {n} bytes", c.name);
        }
        // and one that goes on after its end
        assert_eq!(read(&[&file[..], &[0]].concat()), Err(Stop::Length), "{}", c.name);
        // a file saved for another chain
        assert_eq!(load::<GateInputs>(c.chain + 1, &file, &c.secret).map(|_| ()), Err(Stop::Chain(c.chain)), "{}", c.name);
    }
}

#[test]
fn a_file_changed_in_any_bit_is_refused() {
    for c in cases() {
        let file = save(c.chain, GLOAS, &c.head, &c.inputs).unwrap();
        let (tag, body) = (FILE_TAG.len(), FILE_TAG.len() + 16);
        for at in 0..file.len() {
            for bit in 0..8 {
                let mut f = file.clone();
                f[at] ^= 1 << bit;
                let want = match at {
                    a if a < tag => Stop::Tag,
                    // the length field: the file is no longer as long as it says
                    a if (tag + 8..body).contains(&a) => Stop::Length,
                    // the chain, the body, the sum
                    _ => Stop::Sum,
                };
                assert_eq!(load::<GateInputs>(c.chain, &f, &c.secret).map(|_| ()), Err(want), "{}: byte {at} bit {bit}", c.name);
            }
        }
    }
}

/// The sum is no protection against an edit: whoever changes a file can make the sum again. These edits do, and each is
/// refused by the checks the program runs.
#[test]
fn an_edit_with_the_sum_made_again_is_refused_by_the_replay() {
    for c in cases() {
        let kind1 = matches!(c.inputs.burn, Burn::V1(_));
        let gloas = matches!(c.head, Finalized::Gloas { .. });
        // unedited, the file made this way is accepted
        assert_eq!(run(&c, &c.head, &edited(&c, |_| ())), Ok(c.s.clone()), "{}", c.name);

        // a node of the account proof, the first and the last
        let f = edited(&c, |i| {
            let a = proofs(&mut i.burn).0;
            a[0] = changed(&a[0]);
        });
        assert_eq!(run(&c, &c.head, &f), Err(Stop::Burn(Refused::Account)), "{}", c.name);
        let f = edited(&c, |i| {
            let a = proofs(&mut i.burn).0;
            let last = a.len() - 1;
            a[last] = changed(&a[last]);
        });
        assert_eq!(run(&c, &c.head, &f), Err(Stop::Burn(Refused::Account)), "{}", c.name);

        // a node of the storage proof
        let f = edited(&c, |i| {
            let s = proofs(&mut i.burn).1;
            s[0] = changed(&s[0]);
        });
        assert_eq!(run(&c, &c.head, &f), Err(Stop::Burn(Refused::Storage)), "{}", c.name);

        // the account as the state holds it
        let f = edited(&c, |i| match &mut i.burn {
            Burn::V1(b) => b.nonce += 1,
            Burn::V2(b) => b.nonce += 1,
        });
        assert_eq!(run(&c, &c.head, &f), Err(Stop::Burn(Refused::Account)), "{}", c.name);
        let f = edited(&c, |i| match &mut i.burn {
            Burn::V1(b) => b.storage_root = B256::repeat_byte(1),
            Burn::V2(b) => b.storage_root = B256::repeat_byte(1),
        });
        assert_eq!(run(&c, &c.head, &f), Err(Stop::Burn(Refused::Account)), "{}", c.name);

        // another pool: no account proof is for it
        let f = edited(&c, |i| match &mut i.burn {
            Burn::V1(b) => b.pool = Address::repeat_byte(0x55),
            Burn::V2(b) => b.pool = Address::repeat_byte(0x55),
        });
        // kind 2's key is a hash over the pool, so the secret is no longer this burn's and the file is not read at all
        let want = if kind1 { Refused::Account } else { Refused::Preimage };
        assert_eq!(run(&c, &c.head, &f), Err(Stop::Burn(want)), "{}", c.name);

        // another lock's seed: the storage proof is for this one's slot
        let f = edited(&c, |i| match &mut i.burn {
            Burn::V1(b) => b.seed = B256::repeat_byte(0x55),
            Burn::V2(b) => b.seed = B256::repeat_byte(0x55),
        });
        let want = if kind1 { Refused::Storage } else { Refused::Preimage };
        assert_eq!(run(&c, &c.head, &f), Err(Stop::Burn(want)), "{}", c.name);

        // another key in the slot: the redeemer's secret is not its
        let f = edited(&c, |i| match &mut i.burn {
            Burn::V1(b) => b.redeem_key = B256::repeat_byte(0x55),
            Burn::V2(b) => b.redeem_key = B256::repeat_byte(0x55),
        });
        let want = if kind1 { Refused::Signature } else { Refused::Preimage };
        assert_eq!(run(&c, &c.head, &f), Err(Stop::Burn(want)), "{}", c.name);

        // kind 2: another version or horizon in the statement
        if !kind1 {
            let f = edited(&c, |i| match &mut i.burn {
                Burn::V2(b) => b.horizon += 1,
                Burn::V1(_) => unreachable!(),
            });
            assert_eq!(run(&c, &c.head, &f), Err(Stop::Burn(Refused::Preimage)), "{}", c.name);
        }

        // the execution header: a byte changed, or left out
        if gloas {
            let f = edited(&c, |i| i.execution_header = Some(changed(i.execution_header.as_ref().unwrap())));
            assert_eq!(run(&c, &c.head, &f), Err(Stop::ExecutionHeader), "{}", c.name);
            let f = edited(&c, |i| i.execution_header = None);
            assert_eq!(run(&c, &c.head, &f), Err(Stop::ExecutionHeader), "{}", c.name);
        }
    }
}

/// Every bit of what this crate replays (the execution header and the burn, the end of the body), one at a time, with the
/// sum made again. A changed bit is refused, by the read or by the replay, unless the inputs read from it are the very
/// bytes the program would have read without the change. Two changes do that, and no other is accepted: a field's name
/// written as CBOR bytes instead of text (bit 5 of the name's first byte), which reads as the same field; and a bit of
/// kind 2's blank `r` (the last 32 bytes), which the read replaces with the redeemer's. The bytes before this part, the
/// light client's, are the host's to replay.
fn every_bit_of_the_replayed_part(c: &Case, step: usize) -> (usize, usize, usize) {
    let direct = cbor(&c.inputs);
    let blank = if matches!(c.inputs.burn, Burn::V2(_)) { 32 } else { 0 };
    let file = save(c.chain, GLOAS, &c.head, &c.inputs).unwrap();
    let body = body_of(&file).to_vec();
    let from = body.windows(16).position(|w| w == b"execution_header").expect("the field's name is in the body") - 1;
    let (mut refused_by_read, mut refused_by_replay, mut same) = (0, 0, 0);
    for at in (from..body.len()).step_by(step) {
        for bit in 0..8 {
            let mut b = body.clone();
            b[at] ^= 1 << bit;
            match load::<GateInputs>(c.chain, &file_of(c.chain, &b), &c.secret) {
                Err(_) => refused_by_read += 1,
                Ok(inputs) => match replay(c.chain, GLOAS, &c.head, &inputs) {
                    Err(_) => refused_by_replay += 1,
                    Ok(s) => {
                        assert_eq!(cbor(&inputs), direct, "{}: byte {at} bit {bit} changed the inputs and was accepted", c.name);
                        assert_eq!(s, c.s, "{}", c.name);
                        let a_name_as_bytes = bit == 5 && body[at] >> 5 == 3;
                        assert!(a_name_as_bytes || at >= body.len() - blank, "{}: byte {at} bit {bit} was accepted", c.name);
                        same += 1;
                    }
                },
            }
        }
    }
    (refused_by_read, refused_by_replay, same)
}

#[test]
fn no_changed_bit_of_the_replayed_part_is_accepted_as_other_inputs_kind_2() {
    let (by_read, by_replay, same) = every_bit_of_the_replayed_part(&case(2, true), 1);
    println!("kind 2: refused by the read {by_read}, by the replay {by_replay}, read as the same inputs {same}");
    assert!(by_read > 0 && by_replay > 0);
    assert!(same < (by_read + by_replay) / 8, "only a small part of the changes leaves the inputs as they were");
}

/// kind 1 signs on every read, which is slow unoptimized: every seventh byte
#[test]
fn no_changed_bit_of_the_replayed_part_is_accepted_as_other_inputs_kind_1() {
    let (by_read, by_replay, same) = every_bit_of_the_replayed_part(&case(1, true), 7);
    println!("kind 1: refused by the read {by_read}, by the replay {by_replay}, read as the same inputs {same}");
    assert!(by_read > 0 && by_replay > 0);
    assert!(same < (by_read + by_replay) / 8, "only a small part of the changes leaves the inputs as they were");
}
