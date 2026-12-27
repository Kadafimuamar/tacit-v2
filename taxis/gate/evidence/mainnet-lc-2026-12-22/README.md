# Mainnet light-client proof of the gate program (2026-12-22)

A Groth16 proof, under the ceremony key `tacit-bls-phase2-wrap`, of the mainnet gate program built with its light-client
check only (`--features mainnet,lc-check`): it follows Ethereum mainnet's sync committees from the pinned anchor to a
finalized head and commits that head's slot and execution state root. It reads no burn, so it opens no lock. It shows that
the mainnet build's light client runs and proves under the ceremony key, from the pinned anchor to a live finalized head.

The pinned production ELF (`mainnet-pin.json`, features `mainnet` only) was built in the same run and executed over the same
chain without a burn. It was refused (42,594,753 cycles, the guest panics with `no burn opens`), as it must be. It was not proved.

## What was proved

| | |
|---|---|
| program | `taxis/gate/program`, features `mainnet,lc-check`, built in `ghcr.io/succinctlabs/sp1:v6.2.4` (digest `sha256:75e2583574328663bc4cdfc1cb7804440932500c7bbbd9cfc2a0dafd7e62d9c0`), the image `build-mainnet.sh` pins |
| ELF sha256 | `38ed89babeab958eec92eff7c25c9fd3bbac370f3599b3af7a93f459fc9a20bc` |
| program vkey | `0x001002d204dc0e943ff2054216e961909d785d1f8d307f2f13cc3116372e938c` |
| prover | SP1 6.2.4 with the BLS12-381 port `z0r0z/sp1` at `b3baaf102f3b174283bac212f17bdfcae5251090`, `SP1_CIRCUIT_MODE=dev`, host `--other-groth16-key` |
| ceremony key | `groth16_vk.bin` here, sha256 `bee8798789a88ad622117d9732f976b22cb4518ca2effcbbdc3a447648c0d850`; proving key sha256 `e1d73f59bfb73b37983f70e61993b5572ed6bc804a96588b0a48eb43269460e1` |
| anchor | slot 15,926,592 (`ANCHOR_SLOT`), checked by `../../check-chain.py` (all checks hold) |
| finalized head | slot 15,928,960, one sync-committee handoff |
| public values | `0000000000f30e80` ‖ `734ab51691b01e9f20bfba3e682318fc494c4be62b9c009d2161e42d925ea01c`: the slot (u64, big-endian) and the execution state root |
| execution block | 26,688,353, hash `0x400bb16471d6523751d21102934a02affc5288213c0c7b63cefe48215cc25b14`, whose `stateRoot` is the root above |
| time | 703.7 s for the Groth16 proof (the BLS12-381 wrap 22.8 s), CPU only |

The five public inputs (`public_inputs.json`), in SP1's order:

0. the program vkey above;
1. sha256 of the 40 bytes of public values, masked to 253 bits;
2. the exit code, 0;
3. SP1's recursion `VK_ROOT`, `0x002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352`;
4. the proof nonce, 0 (no lock is named).

## Files

- `gate-groth16.proof.json`: the SP1 proof file as the host wrote it (proof, public values, SP1 version).
- `public_inputs.json`: its five public inputs.
- `export-proof.txt`: the verifying key and the proof in decimal coordinates, written by the port's
  `crates/recursion/gnark-ffi/go/export` from `groth16_vk.bin` and the proof's raw bytes.
- `groth16_vk.bin`: the ceremony's verifying key.
- `bad_inputs.json`: the same inputs with input 1 changed by one, which must fail.
- `verify_groth16.py`: the Groth16 check with Ethereum mainnet's BLS12-381 pairing precompile (one `eth_call`, no dependencies).
- `check_vk.py`: checks that every key line of `export-proof.txt` is in `groth16_vk.bin`.
- `prove-lc.sh`: the proof run as it was done on the box (proving key fetch with its sha256, proof, export).
  `PK_URL` is a read URL for the proving key and is not part of this record.

## How to check

```
cd taxis/gate/evidence/mainnet-lc-2026-12-22
python3 -I verify_groth16.py export-proof.txt public_inputs.json   # ok  pairing check holds
python3 -I verify_groth16.py export-proof.txt bad_inputs.json      # BAD pairing check fails
python3 -I check_vk.py export-proof.txt groth16_vk.bin             # every key line is in the ceremony key
python3 -I ../../check-chain.py                                    # the pinned chain constants and anchor
cast block 26688353 --rpc-url <a mainnet RPC>                      # stateRoot is the committed root
```

Rebuilding: `../../build-mainnet.sh` rebuilds the pinned ELF and its vkey. The lc-check ELF was built in the same run with

```
cd taxis/gate/program && cargo prove build --docker --tag v6.2.4 --locked --no-default-features --features mainnet,lc-check \
  --workspace-directory .. --elf-name taxis-gate-mainnet-lc --output-directory mainnet-elf
```

and its vkey is the one the host printed when proving it (`VKEY` line); `vkey --elf mainnet-elf/taxis-gate-mainnet-lc` reads it too.

## What this does not show

It does not prove a burn or open a lock on mainnet: the lc-check build commits only the finalized head. A full gate proof
over a mainnet burn adds the burn's storage proof under the committed state root.
