//! The mint script of a payment to a pool: the bytes `TaxisLocks.show` reads. One known answer is pinned in all three
//! languages: here, in `tests/taxis-tools.test.mjs` and in `sol/test/MintDomain.t.sol` (which calls the real
//! `TaxisLocks.mintDomain()` of a contract on chain id 1 with the reserver `0x0102..14` and shows these exact scripts to
//! it). `sol/test/TaxisPool.t.sol` (`test_the_mint_script_bytes`) pins the layout against a pool.
//!
//! The vectors were computed with Python's `hashlib` (`sha256("tacit-taxis/mint" ‖ chain id as 8 bytes, big-endian ‖
//! the reserver)[..16]`), not by this crate.
use tacit_taxis::pay::{lock_script, mint_domain, mint_script, parse_mint_script, payment_outputs, MINT_TAG};

const ACCOUNT: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a, 0x11, 0xce];
/// the reserver of the known answer: the bytes 0x01 to 0x14
const RESERVER: [u8; 20] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20];

/// `mintDomain()` of a locks contract on chain id 1 reserving for `RESERVER`
const DOMAIN: &str = "d880913e2d3d0c5354e906016d3d51cd";
/// the same reserver on Sepolia and on the chain id of a local test node
const DOMAIN_SEPOLIA: &str = "0d9f1495812919115f1369a854d4cb3f";
const DOMAIN_ANVIL: &str = "9abcc81b67036c6a63be5203899128cb";
/// what a payment for another chain id (2), another reserver (the last byte 0x15) or a little-endian chain id carries
const DOMAIN_CHAIN_TWO: &str = "e9c8b75d624c030282b83a73f9f1f4a9";
const DOMAIN_OTHER_RESERVER: &str = "342b186133debf0d4c78c866fa753c96";
const DOMAIN_LITTLE_ENDIAN: &str = "c84e02df68c77c31a408b5b29e52d9f4";

/// `6a`, a push of 42 (0x2a), `TXMINT`, the domain, the account: 44 bytes
const SCRIPT: &str = "6a2a54584d494e54d880913e2d3d0c5354e906016d3d51cd00000000000000000000000000000000000a11ce";
/// with a reference of thirty-two 0x11: a push of 74 (0x4a), 76 bytes
const SCRIPT_REF: &str = "6a4a54584d494e54d880913e2d3d0c5354e906016d3d51cd00000000000000000000000000000000000a11ce1111111111111111111111111111111111111111111111111111111111111111";

/// the scripts the tools built before they carried a domain: a push of 26 and of 58 with the tag `PXMINT`
const OLD_SCRIPT: &str = "6a1a50584d494e5400000000000000000000000000000000000a11ce";
const OLD_SCRIPT_REF: &str = "6a3a50584d494e5400000000000000000000000000000000000a11ce1111111111111111111111111111111111111111111111111111111111111111";
/// the old tag in the new layout, and the new tag without the domain
const OLD_TAG: &str = "6a2a50584d494e54d880913e2d3d0c5354e906016d3d51cd00000000000000000000000000000000000a11ce";
const NO_DOMAIN: &str = "6a1a54584d494e5400000000000000000000000000000000000a11ce";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn domain(s: &str) -> [u8; 16] {
    unhex(s).try_into().unwrap()
}

#[test]
fn the_domain_is_the_known_answer() {
    assert_eq!(hex(&mint_domain(1, &RESERVER)), DOMAIN);
    assert_eq!(hex(&mint_domain(11155111, &RESERVER)), DOMAIN_SEPOLIA);
    assert_eq!(hex(&mint_domain(31337, &RESERVER)), DOMAIN_ANVIL);
}

#[test]
fn the_domain_binds_the_chain_the_reserver_and_the_byte_order() {
    let mut other = RESERVER;
    other[19] = 0x15;
    assert_eq!(hex(&mint_domain(2, &RESERVER)), DOMAIN_CHAIN_TWO);
    assert_eq!(hex(&mint_domain(1, &other)), DOMAIN_OTHER_RESERVER);
    // a little-endian chain id is a different domain: the one the contract reads is big-endian
    assert_ne!(hex(&mint_domain(1, &RESERVER)), DOMAIN_LITTLE_ENDIAN);
    let all = [DOMAIN, DOMAIN_SEPOLIA, DOMAIN_ANVIL, DOMAIN_CHAIN_TWO, DOMAIN_OTHER_RESERVER, DOMAIN_LITTLE_ENDIAN];
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert_ne!(a, b);
        }
    }
}

#[test]
fn the_script_without_a_reference() {
    let s = mint_script(&domain(DOMAIN), &ACCOUNT, None);
    assert_eq!(hex(&s), SCRIPT);
    assert_eq!(s.len(), 44);
    assert_eq!(&s[..2], &[0x6a, 0x2a][..], "OP_RETURN, a direct push of 42 bytes");
    assert_eq!(&s[2..8], MINT_TAG);
    assert_eq!(MINT_TAG, b"TXMINT");
}

#[test]
fn the_script_with_a_reference() {
    let reference = [0x11u8; 32];
    let s = mint_script(&domain(DOMAIN), &ACCOUNT, Some(&reference));
    assert_eq!(hex(&s), SCRIPT_REF);
    assert_eq!(s.len(), 76);
    assert_eq!(&s[..2], &[0x6a, 0x4a][..], "a direct push of 74 bytes");
}

#[test]
fn a_script_reads_back_for_its_own_domain_and_nothing_else_does() {
    let d = domain(DOMAIN);
    let reference = [7u8; 32];
    assert_eq!(parse_mint_script(&d, &mint_script(&d, &ACCOUNT, None)), Some((ACCOUNT, None)));
    assert_eq!(parse_mint_script(&d, &mint_script(&d, &ACCOUNT, Some(&reference))), Some((ACCOUNT, Some(reference))));
    assert_eq!(parse_mint_script(&d, &unhex(SCRIPT)), Some((ACCOUNT, None)));
    assert_eq!(parse_mint_script(&d, &unhex(SCRIPT_REF)), Some((ACCOUNT, Some([0x11u8; 32]))));
    // another tag, a wrong push, a zero account, a lock output, a script of another length
    let mut other = mint_script(&d, &ACCOUNT, None);
    other[2] = b'P';
    assert_eq!(parse_mint_script(&d, &other), None);
    let mut push = mint_script(&d, &ACCOUNT, None);
    push[1] = 0x29;
    assert_eq!(parse_mint_script(&d, &push), None);
    assert_eq!(parse_mint_script(&d, &mint_script(&d, &[0u8; 20], None)), None);
    assert_eq!(parse_mint_script(&d, &lock_script(&[9u8; 32])), None);
    assert_eq!(parse_mint_script(&d, &mint_script(&d, &ACCOUNT, None)[..43]), None);
    let mut long = mint_script(&d, &ACCOUNT, Some(&reference));
    long.push(0);
    assert_eq!(parse_mint_script(&d, &long), None, "one byte too many");
}

/// the payments of before the domain, and the ones for another pool or chain, mint nothing: `TaxisLocks._memo` answers
/// them with `NoMint` (`sol/test/MintDomain.t.sol` shows the same bytes to the real contract), so the parser refuses them
#[test]
fn the_old_scripts_and_the_wrong_domains_are_refused() {
    let d = domain(DOMAIN);
    for old in [OLD_SCRIPT, OLD_SCRIPT_REF, OLD_TAG, NO_DOMAIN] {
        assert_eq!(parse_mint_script(&d, &unhex(old)), None, "{old}");
    }
    // a payment made for another chain id, another reserver, the right chain id in little-endian: wrong domain
    for wrong in [DOMAIN_CHAIN_TWO, DOMAIN_OTHER_RESERVER, DOMAIN_LITTLE_ENDIAN, DOMAIN_SEPOLIA] {
        let for_another = mint_script(&domain(wrong), &ACCOUNT, None);
        assert_eq!(parse_mint_script(&d, &for_another), None, "{wrong}");
        // and the other way: this domain's script is not theirs
        assert_eq!(parse_mint_script(&domain(wrong), &unhex(SCRIPT)), None, "{wrong}");
        assert!(parse_mint_script(&domain(wrong), &for_another).is_some());
    }
    // the zero domain is no domain
    assert_eq!(parse_mint_script(&d, &mint_script(&[0u8; 16], &ACCOUNT, None)), None);
    // the old scripts are shorter than any script of the layout, whatever the domain
    assert_eq!(unhex(OLD_SCRIPT).len(), 28);
    assert_eq!(unhex(OLD_SCRIPT_REF).len(), 60);
}

#[test]
fn a_payment_pays_the_lock_then_names_the_account() {
    let key = [5u8; 32];
    let d = domain(DOMAIN);
    let outs = payment_outputs(&d, &key, 10_000, &ACCOUNT, None);
    assert_eq!(outs.len(), 2);
    assert_eq!(outs[0], (10_000, lock_script(&key)));
    assert_eq!(hex(&outs[0].1), format!("5120{}", "05".repeat(32)));
    assert_eq!(outs[1], (0, mint_script(&d, &ACCOUNT, None)));
    assert_eq!(hex(&outs[1].1), SCRIPT);
    // the second output is what `parse_mint_script` reads for this pool and for no other
    assert_eq!(parse_mint_script(&d, &outs[1].1), Some((ACCOUNT, None)));
    assert_eq!(parse_mint_script(&domain(DOMAIN_CHAIN_TWO), &outs[1].1), None);
}
