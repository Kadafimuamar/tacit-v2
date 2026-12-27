# fast-real: the sealed pool v2 key

`t1.json` was written by `tools/pool-v2/make-fast-real-fixture.mjs`. It holds a shield, then T1, proven with the sealed phase-2 proving key, plus a garnish v2 packet for the same eight public inputs. `test/FastRealKey.t.sol` replays it.

Its `garnish.runtime_keccak` (0x85ea4df8…5083) is the runtime that was pinned when the fixture was made. The pinned runtime is now 0xa51445da…e685, the same program with a test of the returned size after each precompile call; a packet does not depend on the runtime, and the tests replay this one unchanged on the pinned runtime.

## Key files

Each file was read through the public gateway https://ipfs.filebase.io/ipfs/CID. Its sha256 was checked against `seal.json` and the key manifest `QmZZxdAGepHg62WGdehMowBpBibEsWE1dTgGufc7AXcmHA`.

| file | CID | bytes | sha256 |
|---|---|---|---|
| transact_final.zkey | QmTQVRRaNL6NhHe41jdKuZ7n9CXAMEy9A6BHnN4ok8Xmw5 | 32,885,080 | 4a126477b0c8d3d49dd6959738146ea05de0488c8bed21820117cf8815bde9e7 |
| transact_vk.json | QmWer2YN8H97YgEKMfogKbDmj5i2KMvsnanN2nnUFnxuUM | 5,888 | 80ac2ecd621f1dfd10bd685427a78e77154c826ac2790664c5238e42c7e38618 |
| seal.json | QmSBk6teSXRskSi7SgPjsjXM38wn2EZCPcQFTYmzxw7izv | 950 | d5e0008f5ac14c9a533e91a4e43d9fc3807664d54684143a1b8269f4b64e9981 |
| transact.r1cs | QmcdKp7dK5i4qYbzHYETYEkW4AHxK8ebo8ND2z7jnpPFdh | 18,069,780 | f3f5863bc92d8e886725dab25a2c71f3c2b044828af4e37a92b85ad7d61244df |
| transact.wasm | QmZDS9ErcTbjM8DF59mXm7fFVtLtduKEqQN1GiGf5XhiST | 161,565 | 8d473e20a0df75d4afc32db3a6ec0def283f11ab3d7aaeb98587bed38ed6c01e |
| ptau (phase-2 pool, prepared) | Qmc9xudGYkdAZWWKiktV3fEzFbEqjPusp5vfkPRGLsBTDs | 113,246,032 | d86d93842312f8e3b5fe1606ca003f292619358127b836e4be09574e56744835 (= seal `ptau_sha256`) |

The phase-1 `pool16.ptau` (QmcFLaE1wUsqGvHEAtw2zKN896MNJr2EjWsk6QingbqJ1z, 37,748,992 B, sha256 `b31e79aee54365b3999fc6b7d65ce21948e412b669ef7cf4494e07a5a0b306fe`) is the source of the seal's ptau: `snarkjs powersoftau prepare phase2` on it gives the prepared file above byte for byte, and it is byte for byte `tacit-p1ceremony export-ptau <commons> 16` of the phase-1 commons (sha256 `179c2f49c6a24d036f7036af271f944bc3fe58d4c43c6b47b90ebd1d609ef438`), re-sealed on 2026-12-27 from the public 2^25 chain (phase-1 manifest `QmVMR7RmpFSaKvWijTLQAvwFzNgkSRam28ztHmzW2cisu2`, 17 files), whose 16 links verify from the all-generators start (`tacit-p1ceremony verify-chain`).

## Checks run on 2026-12-21 (snarkjs 0.7.6, Node 24.12.0)

- `snarkjs zkey export verificationkey transact_final.zkey` gives exactly `transact_vk.json`.
- `snarkjs zkey verify transact.r1cs <phase-2 pool ptau> transact_final.zkey` printed **`ZKey Ok!`** and exited 0, in 57 s.
  - The full output is in `zkey-verify.log` (colour codes stripped; sha256 `521928d0c88df70ca9e8c3e98ec9a0d3b0bd6a248881c5037827157ae3996e5a`).
  - It lists contributions #1 to #110 and then #111, the beacon.
  - Beacon generator `3a4fa943460389445c754d3b0e60af4fbb9a37f5852af0d75a4f319a4bffa504` and iterations exp 10 are equal to the seal's `beacon` and `beacon_iterations_exp`.
- The 110 coordinator signatures in the transcript pinned on IPFS (`render-transcript-2026-12-21.json`, CID `QmUTLDCydjgPcr7NSuiZFqLDacTmsk8QgHAz1VBJ9RL8X2`; its head snapshot is CID `QmNPPp5jmJuXv2be5CuPe16eKWSxCyav2RLLxL2yG1vdR9`) verify against the key `01d49af0…ba64c`. The receipts chain from the base `734cd47b…` to the head `347e1eb6…`, which is the seal's `head_sha256`.

## Not checked here

- Who the 16 phase-1 contributors are (their names are self-declared), and when the phase-1 beacon plan (Bitcoin block 980298, quicknet round 34850453) was chosen: it replaced an earlier plan after the chain had closed (the transcript dates the closing 2026-12-15 15:29:15Z and the plan 16:52:22Z), and its time is the coordinator's own signature. `snarkjs powersoftau verify` cannot check the ptau: the file carries no contribution records.
- Matching each contribution hash that `zkey verify` printed to a transcript receipt. The receipts record file sha256s, not the MPC hashes.
- When the phase-2 beacon plan was chosen (its time is the coordinator's own signature). The derivation itself was recomputed on 2026-12-27: the beacon is SHA-256(`tacit-praxis-bls12-381-phase2-beacon-v1` || hash of Bitcoin block 980370 || SHA-256(signature of drand quicknet round 34864952)), with the block hash from two explorers and the drand signature checked against the quicknet public key.
