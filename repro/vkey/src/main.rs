//! ziren-vkey FILE...  prints, per file: its path, `vk.bytes32()` and `vk.hash_u32()` (the eight words a zk-stages
//! fixture.json pins as `zkm_vk_digest`). A file ending in `.bin` is read as a bincode `ZKMVerifyingKey` (a fixture's
//! application_vk.bin); any other file is an ELF, set up with the hardened host SDK (c7e7058) to get its key.
//! For an ELF that is the c7e7058 SDK's key, NOT the key of the proving runtime e4e7f03c that slow-mode/guest-pin.json and the
//! bridge's guests.json pin (repro/REPRODUCE.md section 5); for a `.bin` it is the key in the file, whatever runtime wrote it.
//! No Cargo.lock is committed beside this crate: its crates.io dependencies resolve at build time.
use zkm_sdk::{HashableKey, ProverClient, ZKMVerifyingKey};

fn main() {
    let client = ProverClient::cpu();
    for path in std::env::args().skip(1) {
        let bytes = std::fs::read(&path).expect("read file");
        let vk: ZKMVerifyingKey = if path.ends_with(".bin") {
            bincode::deserialize(&bytes).expect("bincode ZKMVerifyingKey")
        } else {
            client.setup(&bytes).1
        };
        println!("{path} {} {:?}", vk.bytes32(), vk.hash_u32());
    }
}
