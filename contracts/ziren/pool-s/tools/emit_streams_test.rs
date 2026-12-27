
    // ── Appended by contracts/ziren/pool-s/tools/emit-streams.sh into a SCRATCH COPY of cxfer-core only (the committed crate is
    // never edited). Writes the six witness streams the Ziren and SP1 builds are both run on, with the public values the
    // native guest logic commits for each, so the zkVM runs can be compared byte for byte against them and each other.
    //
    // Stream file format (`*.stream`): per item, a tag byte then the value: 0 = Vec<u8> (u32 LE length, bytes), 1 = u64 LE,
    // 2 = u32 LE, 3 = u8. The hosts turn each item into one `stdin.write(&value)` of that type, which is exactly what the
    // guests' `io::read::<T>()` calls consume.
    fn emit_items(dir: &str, name: &str, items: &[Item], pv: &[u8]) {
        let mut out = Vec::new();
        for it in items {
            match it {
                Item::Bytes(b) => {
                    out.push(0u8);
                    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                    out.extend_from_slice(b);
                }
                Item::U64(v) => {
                    out.push(1);
                    out.extend_from_slice(&v.to_le_bytes());
                }
                Item::U32(v) => {
                    out.push(2);
                    out.extend_from_slice(&v.to_le_bytes());
                }
                Item::U8(v) => {
                    out.push(3);
                    out.push(*v);
                }
            }
        }
        std::fs::write(format!("{dir}/{name}.stream"), out).unwrap();
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        std::fs::write(format!("{dir}/{name}.pv.hex"), hex(pv) + "\n").unwrap();
    }

    #[test]
    fn emit_ziren_comparison_streams() {
        let Ok(dir) = std::env::var("EMIT_STREAMS_DIR") else { return };

        // The witness elf-vkey-pin.json's `_no_smoke_proof_yet` names for the relay (resume state only, n_entries = 0,
        // num_headers = 0) is REFUSED by the guest logic (gate_relay.rs: "a proof with no blocks takes in at least one log
        // entry"). It is still emitted, with no public values, so both zkVM builds can be shown to refuse it the same way.
        let mut asm = fresh();
        let mut w = StreamWriter::new();
        w.u64(asm.gate_chain_id).bytes(&asm.gate_address);
        asm.write_prior_state(&mut w);
        w.u32(0);
        let anchor = asm.next_anchor();
        w.u64(anchor).u32(0);
        let refused = std::panic::catch_unwind(|| {
            let mut r = StreamReader::new(w.items.clone());
            run_relay(&mut r)
        });
        assert!(refused.is_err(), "the n_entries = 0, num_headers = 0 relay witness is refused");
        emit_items(&dir, "relay-noop-refused", &w.items, &[]);

        // (a) relay, trivial: the smallest witness the guest accepts. Resume state, ONE log entry, num_headers = 0 (LogOnly).
        asm.record_crossout(entry_at(CLAIM_A, EARLIER));
        let mut w = StreamWriter::new();
        let pv = asm.assemble_log(&mut w, 1);
        let mut r = StreamReader::new(w.items.clone());
        assert_eq!(run_relay(&mut r), pv);
        r.finish();
        emit_items(&dir, "relay-trivial", &w.items, &pv);

        // The mint witness the pin file names (n = 0 burns) is REFUSED too (gate_mint.rs: "mint: empty batch"). Emitted with
        // no public values, as above.
        let asm0 = fresh();
        let mut w = StreamWriter::new();
        asm0.assemble_mints(&mut w, &[]);
        let refused = std::panic::catch_unwind(|| {
            let mut r = StreamReader::new(w.items.clone());
            run_mint(&mut r)
        });
        assert!(refused.is_err(), "the n = 0 mint witness is refused");
        emit_items(&dir, "mint-noop-refused", &w.items, &[]);

        // (a) mint, trivial: the smallest witness the guest accepts, n = 1. The test suite's own round trip: one cross-out
        // minted on Bitcoin (block 101), that note burned (block 102), and the mint of that one burn against those roots.
        let mut sc = minted();
        let cb = sc.asm.chain_binding;
        let src_leaf = btc_note_leaf(&ASSET, &sc.cx, &sc.cy, &AUTH);
        let nu = nullifier(&src_leaf);
        let burn_tx = tx(&[([0xc0; 32], 0), (sc.mint_txid, 0)], &[(546, p2tr(&[0x55; 32]))], Some(&burn_env(&nu, &gate_dest_commitment(&[0x2a; 32], 900, &memo_hash(&PINNED_MEMO), &FEE_TO), &cb, &sc.mint_txid)));
        let (b102, _) = block(sc.tip, 102, vec![burn_tx]);
        let mut w = StreamWriter::new();
        let pv2 = sc.asm.assemble_relay(&mut w, 102, &[b102]);
        replay_relay(w.items.clone(), &pv2);
        let req = BurnRequest {
            spent_txid: sc.mint_txid, spent_vout: 0, asset: ASSET, cx: sc.cx, cy: sc.cy, auth_key: AUTH, bound: 0,
            total_units: UNITS, blinding: [0u8; 32], units_out: 900, inner: [0x2a; 32], memo: PINNED_MEMO.to_vec(), fee_to: FEE_TO,
        };
        let mut w = StreamWriter::new();
        sc.asm.assemble_mints(&mut w, &[req]);
        let mut r = StreamReader::new(w.items.clone());
        let pv = run_mint(&mut r);
        r.finish();
        emit_items(&dir, "mint-trivial", &w.items, &pv);

        // (b) relay, rich: ONE proof over two blocks that takes in two log entries and folds every op the gate's lane has.
        //   block 101: two 0x6F cross-out mints (units 1000 and 2000, so distinct notes and nullifiers) and the REAL
        //              conserving_m2 0x39 bound transfer (fixtures/cxfer_conservation_diff.json: kernel + BP+ m=2 range);
        //   block 102: both minted notes burned by owner-signed 0x2B envelopes (distinct inner / unitsOut / memo).
        let mut bw = bound_world();
        let (k1, k2) = ([0x63u8; 32], [0x62u8; 32]);
        let bt = bound_tx(&bw, &[(546, p2tr(&k1)), (546, p2tr(&k2))]);
        let (u_a, u_b) = (UNITS, 2 * UNITS);
        let (cxa, cya) = pedersen_commit_xy(u_a, &[0u8; 32]);
        let (cxb, cyb) = pedersen_commit_xy(u_b, &[0u8; 32]);
        let asm = &mut bw.asm;
        asm.record_crossout(CrossOutEntry { claim_id: CLAIM_A, dest_commitment: btc_note_leaf(&ASSET, &cxa, &cya, &AUTH), bridge_id: ASSET, units: u_a, time: EARLIER });
        asm.record_crossout(CrossOutEntry { claim_id: CLAIM_B, dest_commitment: btc_note_leaf(&ASSET, &cxb, &cyb, &AUTH), bridge_id: ASSET, units: u_b, time: EARLIER });
        let ma = tx(&[([0x02; 32], 0)], &[(546, p2tr(&AUTH))], Some(&mint_env(&CLAIM_A, &cxa, &cya, u_a)));
        let mb = tx(&[([0x03; 32], 0)], &[(546, p2tr(&AUTH))], Some(&mint_env(&CLAIM_B, &cxb, &cyb, u_b)));
        let (ta, tb) = (bitcoin::compute_txid(&ma).unwrap(), bitcoin::compute_txid(&mb).unwrap());
        let (b101, tip) = block([0xaa; 32], 101, vec![ma, mb, bt]);
        let cb = asm.chain_binding;
        let (inner_a, inner_b) = ([0x2au8; 32], [0x2bu8; 32]);
        let (out_a, out_b) = (900u64, 1950u64);
        let memo_b = [0x5bu8; 1152];
        let nua = nullifier(&btc_note_leaf(&ASSET, &cxa, &cya, &AUTH));
        let nub = nullifier(&btc_note_leaf(&ASSET, &cxb, &cyb, &AUTH));
        let burn_a = tx(&[([0xc1; 32], 0), (ta, 0)], &[(546, p2tr(&[0x55; 32]))], Some(&burn_env(&nua, &gate_dest_commitment(&inner_a, out_a, &memo_hash(&PINNED_MEMO), &FEE_TO), &cb, &ta)));
        let burn_b = tx(&[([0xc2; 32], 0), (tb, 0)], &[(546, p2tr(&[0x56; 32]))], Some(&burn_env(&nub, &gate_dest_commitment(&inner_b, out_b, &memo_hash(&memo_b), &[0u8; 20]), &cb, &tb)));
        let (b102, _) = block(tip, 102, vec![burn_a, burn_b]);
        let mut w = StreamWriter::new();
        let pv = asm.assemble_relay(&mut w, 101, &[b101, b102]);
        replay_relay(w.items.clone(), &pv);
        assert_eq!(asm.state.crossouts_folded(), 2, "both cross-outs minted");
        assert_eq!(asm.state.burn_count, 3, "both burns recorded (the burn set holds its sentinel too)");
        assert_eq!(asm.state.note_count, 4, "two minted notes and the two outputs of the bound transfer");
        assert_eq!(asm.state.live.len(), 2, "the two bound outputs are live; the minted notes were burned");
        emit_items(&dir, "relay-rich", &w.items, &pv);

        // (b) mint, rich: n = 2, both burns above, against the roots that relay proof committed.
        let reqs = [
            BurnRequest {
                spent_txid: ta, spent_vout: 0, asset: ASSET, cx: cxa, cy: cya, auth_key: AUTH, bound: 0, total_units: u_a,
                blinding: [0u8; 32], units_out: out_a, inner: inner_a, memo: PINNED_MEMO.to_vec(), fee_to: FEE_TO,
            },
            BurnRequest {
                spent_txid: tb, spent_vout: 0, asset: ASSET, cx: cxb, cy: cyb, auth_key: AUTH, bound: 0, total_units: u_b,
                blinding: [0u8; 32], units_out: out_b, inner: inner_b, memo: memo_b.to_vec(), fee_to: [0u8; 20],
            },
        ];
        let mut w = StreamWriter::new();
        asm.assemble_mints(&mut w, &reqs);
        let mut r = StreamReader::new(w.items.clone());
        let pv = run_mint(&mut r);
        r.finish();
        emit_items(&dir, "mint-rich", &w.items, &pv);
    }
}
