// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script, console2} from "forge-std/Script.sol";
import {ShieldedPoolV2} from "../../src/ShieldedPoolV2.sol";
import {DualMode} from "../../src/DualMode.sol";
import {TransactVerifier} from "../../src/TransactVerifier.sol";
import {DeployPoolV2} from "../../script/DeployPoolV2.s.sol";

/// Fast mode through the real deploy path, on a local node. test/runs/fast-deploy-smoke.sh runs it in this order:
///   1. script/DeployPoolV2.s.sol lands the whole suite (the ceremony TransactVerifier, garnish v2, DualMode, the pool ...);
///   2. `addresses()` prints where (the deploy's own `plan`, the same function the deploy uses);
///   3. tools/pool-v2/make-fast-real-fixture.mjs makes two real fast statements bound to THAT pool and this chain
///      (a = the spend, b = a second statement with another exit/fee split), proven with the sealed phase-2 key and the garnish prover;
///   4. `shield(a)` (broadcast), `refusals(a, b)` (read-only: every case below must be refused and spend nothing),
///      `spend(a)` (broadcast: the real spend), `afterSpend(a)` (read-only: replay, the fastOff switch, state).
/// Every case prints PASS or FAIL; a script run with any FAIL reverts at its end (exit code 1).
/// anvil's dev accounts: 0 deploys, 2 shields, 3 sends the spend, 4 sends the refused ones.
contract FastDeploySmoke is Script {
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    uint256 constant K2 = 0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a;
    uint256 constant K3 = 0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6;
    uint256 constant K4 = 0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a;
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    /// The proof is 0x00 (mode) || 512 bytes of BLS || the garnish packet.
    uint256 constant BLS_END = 513;
    /// geth's txpool limit on a whole transaction.
    uint256 constant TXPOOL_MAX = 131072;

    uint256 failures;

    // ───────────────────────────── where the deploy landed things ─────────────────────────────

    function suite() internal returns (DeployPoolV2.Suite memory) {
        address deployer = vm.envAddress("POOL_V2_DEPLOYER");
        string memory tag = vm.envOr("POOL_V2_SALT_TAG", string("v1"));
        return new DeployPoolV2().plan(deployer, tag);
    }

    function addresses() external {
        DeployPoolV2.Suite memory s = suite();
        console2.log("ADDR pool", s.pool);
        console2.log("ADDR verifier", s.verifier);
        console2.log("ADDR bls", s.bls);
        console2.log("ADDR garnish", s.garnish);
        console2.log("ADDR sp1Verifier", s.sp1Verifier);
        console2.log("ADDR chainid", block.chainid);
    }

    // ───────────────────────────── the phases ─────────────────────────────

    /// The shield the spend needs (broadcast). The pool must be empty and the fixture must be bound to this pool and chain.
    function shield(string calldata fx) external {
        string memory json = vm.readFile(fx);
        ShieldedPoolV2 pool = ShieldedPoolV2(suite().pool);
        _bound(json, pool);
        require(pool.root() == vm.parseJsonUint(json, ".emptyRoot"), "the pool is not empty");
        vm.broadcast(K2);
        pool.shield{value: 1 ether}(ETH, uint64(vm.parseJsonUint(json, ".shield.units")), vm.parseJsonUint(json, ".shield.inner"), "");
        require(pool.root() == vm.parseJsonUint(json, ".shield.rootAfter"), "root after shield (Solidity tree = JS tree)");
        console2.log("shield: root", pool.root());
    }

    /// Every case here must be refused with the named error, and must leave the pool as it was (read-only: nothing is broadcast).
    function refusals(string calldata fa, string calldata fb) external {
        string memory ja = vm.readFile(fa);
        string memory jb = vm.readFile(fb);
        DeployPoolV2.Suite memory s = suite();
        ShieldedPoolV2 pool = ShieldedPoolV2(s.pool);
        DualMode dual = DualMode(s.verifier);
        _bound(ja, pool);
        _bound(jb, pool);
        ShieldedPoolV2.Transaction memory a = _tx(ja);
        ShieldedPoolV2.Transaction memory b = _tx(jb);
        uint256[8] memory pub = _pub(ja);
        uint256 rootBefore = pool.root();
        bytes4 BAD = ShieldedPoolV2.InvalidProof.selector;

        console2.log("--- the legs on the deployed contracts (read-only calls) ---");
        _legs(s, a.proof, pub);

        _flips(pool, ja, a.proof.length);

        console2.log("--- the two legs bound to one statement: each leg valid for ITS statement, mixed ---");
        {
            ShieldedPoolV2.Transaction memory t = _tx(ja);
            t.proof = bytes.concat(hex"00", _slice(a.proof, 1, 512), _slice(b.proof, BLS_END, b.proof.length - BLS_END));
            _refused("BLS valid for A + garnish packet valid for B (garnish leg must refuse)", pool, t, BAD);
            t.proof = bytes.concat(hex"00", _slice(b.proof, 1, 512), _slice(a.proof, BLS_END, a.proof.length - BLS_END));
            _refused("BLS valid for B + garnish packet valid for A (BLS leg must refuse)", pool, t, BAD);
        }

        console2.log("--- a wrong public input (each of these changes the statement the pool computes) ---");
        {
            ShieldedPoolV2.Transaction memory t = _tx(ja);
            t.out[1] += 1;
            _refused("out[1] + 1", pool, t, BAD);
            t = _tx(ja);
            t.exit -= 1;
            _refused("exit - 1 (publicOut changes)", pool, t, BAD);
            t = _tx(ja);
            (t.exit, t.fee) = (t.exit - 1, t.fee + 1);
            _refused("exit - 1, fee + 1 (same publicOut, other extHash)", pool, t, BAD);
            t = _tx(ja);
            t.recipient = address(0xdead);
            _refused("recipient changed (extHash)", pool, t, BAD);
            t = _tx(ja);
            t.relayer = address(0xdead);
            _refused("relayer changed (extHash)", pool, t, BAD);
            t = _tx(ja);
            t.memo0[7] ^= 0x01;
            _refused("memo0 byte flipped (extHash)", pool, t, BAD);
            t = _tx(ja);
            t.nf[0] += 1;
            _refused("nullifier 0 + 1", pool, t, BAD);
            t = _tx(ja);
            t.asset = 5;
            _refused("asset 5 (not listed in this pool)", pool, t, ShieldedPoolV2.UnknownAsset.selector);
            t = _tx(ja);
            t.root = t.root + 1;
            _refused("root not in the pool's history", pool, t, ShieldedPoolV2.UnknownRoot.selector);
            // the statement of b is a real statement too, but A's proof is not a proof of it
            t = _tx(ja);
            (t.exit, t.fee) = (b.exit, b.fee);
            _refused("A's proof under B's exit/fee split", pool, t, BAD);
        }

        console2.log("--- the proof's shape ---");
        {
            ShieldedPoolV2.Transaction memory t = _tx(ja);
            t.proof = bytes.concat(hex"00", _slice(a.proof, 1, 512));
            _refused("BLS proof alone (no garnish packet)", pool, t, BAD);
            t.proof = bytes.concat(hex"00", _slice(a.proof, BLS_END, a.proof.length - BLS_END));
            _refused("garnish packet alone (no BLS proof)", pool, t, BAD);
            t = _tx(ja);
            t.proof[0] = 0x02;
            _refused("mode byte 0x02", pool, t, BAD);
            t.proof[0] = 0xff;
            _refused("mode byte 0xff", pool, t, BAD);
            t = _tx(ja);
            t.proof[0] = 0x01;
            _refused("fast bytes under the slow tag 0x01", pool, t, BAD);
            t = _tx(ja);
            t.proof = "";
            _refused("empty proof", pool, t, BAD);
            t = _tx(ja);
            t.proof = _slice(a.proof, 0, a.proof.length - 1);
            _refused("proof one byte short", pool, t, BAD);
            t = _tx(ja);
            t.proof = bytes.concat(a.proof, new bytes(dual.FAST_MAX_PROOF() + 1 - (a.proof.length - 1)));
            _refused("proof one byte over FAST_MAX_PROOF", pool, t, BAD);
        }

        console2.log("--- a valid proof with trailing bytes (information, not a pass/fail) ---");
        {
            ShieldedPoolV2.Transaction memory t = _tx(ja);
            t.proof = bytes.concat(a.proof, hex"00");
            (bool ok, bytes4 sel) = _try(pool, t);
            if (ok) {
                console2.log("INFO  accepted with one trailing zero byte");
            } else {
                console2.log("INFO  refused with one trailing zero byte, error selector:");
                console2.logBytes4(sel);
            }
        }

        require(pool.root() == rootBefore, "a refused case changed the root");
        require(!pool.spent(a.nf[0]) && !pool.spent(a.nf[1]), "a refused case spent a nullifier");
        _check("pool state unchanged by all of the above (root, nullifiers)", true);
        _done("refusals");
    }

    /// One flipped bit at a time, in the BLS part and in the garnish packet: every one must be refused.
    /// The BLS part is A (G1, 128 B) || B (G2, 256 B) || C (G1, 128 B) in EIP-2537's encoding: every 64-byte field element starts with
    /// 16 zero bytes of padding, which the precompiles require to be zero. Offsets below are inside that part (the mode byte is before it).
    function _flips(ShieldedPoolV2 pool, string memory ja, uint256 proofLen) internal {
        bytes4 BAD = ShieldedPoolV2.InvalidProof.selector;
        console2.log("--- one flipped bit in the BLS part: a data byte of A, B and C, and two padding bytes ---");
        {
            uint256[6] memory at = [uint256(100), 150, 383, 500, 5, 200];
            string[6] memory what = ["A data", "B data", "B last byte", "C data", "A padding", "B padding"];
            for (uint256 k; k < at.length; ++k) {
                ShieldedPoolV2.Transaction memory t = _tx(ja);
                t.proof[1 + at[k]] ^= 0x01;
                _refused(string.concat("BLS bit flipped at byte ", vm.toString(1 + at[k]), " (", what[k], ")"), pool, t, BAD);
            }
        }
        // The packet's word 75 is the grind nonce (calldata word 83 of the garnish call, which starts with the 8 public words);
        // the verifier refuses a nonce of 2^64 or more.
        console2.log("--- one flipped bit in the garnish packet: early body, last byte, the grind nonce (low byte, high byte) ---");
        {
            uint256[4] memory at = [uint256(BLS_END + 300), BLS_END + 75 * 32 + 31, BLS_END + 75 * 32, proofLen - 1];
            string[4] memory what = ["body", "grind nonce, low byte", "grind nonce, high byte: nonce >= 2^64", "last byte"];
            for (uint256 k; k < at.length; ++k) {
                ShieldedPoolV2.Transaction memory t = _tx(ja);
                t.proof[at[k]] ^= 0x01;
                _refused(string.concat("garnish bit flipped at byte ", vm.toString(at[k]), " (", what[k], ")"), pool, t, BAD);
            }
        }
    }

    /// The spend (broadcast), then what it must have done.
    function spend(string calldata fa) external {
        string memory ja = vm.readFile(fa);
        ShieldedPoolV2 pool = ShieldedPoolV2(suite().pool);
        _bound(ja, pool);
        ShieldedPoolV2.Transaction memory t = _tx(ja);
        uint256 recipientBefore = t.recipient.balance;
        uint256 relayerBefore = t.relayer.balance;
        uint256 heldBefore = pool.held(ETH);
        uint256 nextBefore = pool.nextIndex();
        _logCalldata(t);

        vm.broadcast(K3);
        pool.transact{gas: 12_000_000}(t);

        _check("root after the spend = the fixture's", pool.root() == vm.parseJsonUint(ja, ".rootAfter"));
        _check("nullifier 0 spent", pool.spent(t.nf[0]));
        _check("recipient paid exit * unit", t.recipient.balance - recipientBefore == uint256(t.exit) * 1e10);
        _check("relayer paid fee * unit", t.relayer.balance - relayerBefore == uint256(t.fee) * 1e10);
        _check("held fell by exit + fee", heldBefore - pool.held(ETH) == uint256(t.exit) + t.fee);
        _check("two outputs added to the tree", pool.nextIndex() == nextBefore + 2);
        _done("spend");
    }

    /// The size of the transaction's calldata and what EIP-7623 charges for it at least: 21,000 + 10 per token, a zero byte being one
    /// token and any other byte four. A fast spend's gas used is this floor when the execution costs less (it does), so the receipt's
    /// gas used must equal the last number printed here.
    function _logCalldata(ShieldedPoolV2.Transaction memory t) internal pure {
        bytes memory cd = abi.encodeCall(ShieldedPoolV2.transact, (t));
        uint256 zeros;
        for (uint256 i; i < cd.length; ++i) if (cd[i] == 0) ++zeros;
        console2.log("spend: proof bytes", t.proof.length);
        console2.log("spend: transact calldata bytes", cd.length);
        console2.log("spend: zero bytes in it", zeros);
        console2.log("spend: EIP-7623 floor gas", 21_000 + 10 * (zeros + 4 * (cd.length - zeros)));
    }

    /// After the spend: replay, the fastOff switch, and who is who.
    function afterSpend(string calldata fa) external {
        string memory ja = vm.readFile(fa);
        DeployPoolV2.Suite memory s = suite();
        ShieldedPoolV2 pool = ShieldedPoolV2(s.pool);
        DualMode dual = DualMode(s.verifier);
        ShieldedPoolV2.Transaction memory t = _tx(ja);

        console2.log("--- replay ---");
        _refused("the same transaction again (nullifier spent)", pool, t, ShieldedPoolV2.Spent.selector);

        console2.log("--- the fastOff switch does not misfire ---");
        _check("fastOff is false after honest traffic", !dual.fastOff());
        // the BLS leg works, so the one switch there is reverts StillWorks; with too little gas it reverts LowGas
        _reverts("tripDead() with 5,000,000 gas", address(dual), 5_000_000, DualMode.StillWorks.selector);
        _reverts("tripDead() with 1,000,000 gas", address(dual), 1_000_000, DualMode.LowGas.selector);
        _check("fastOff is still false", !dual.fastOff());

        console2.log("--- wiring and code (read back from the chain) ---");
        _check("pool's verifier is DualMode", address(pool.verifier()) == s.verifier);
        _check("DualMode's BLS verifier is the suite's", address(dual.bls()) == s.bls);
        _check("DualMode's garnish is the suite's, runtime = GARNISH_RUNTIME", dual.garnish() == s.garnish && s.garnish.codehash == dual.GARNISH_RUNTIME());
        _check("BLS verifier code = the build's TransactVerifier", s.bls.codehash == keccak256(type(TransactVerifier).runtimeCode));
        address stream = address(dual.slow().SHRINK());
        _check("slow leg's stream is a contract", stream.code.length != 0);
        console2.log("BLS verifier codehash", vm.toString(s.bls.codehash));
        console2.log("garnish codehash", vm.toString(s.garnish.codehash));
        console2.log("slow stream address", stream);
        console2.log("slow stream codehash", vm.toString(stream.codehash));
        _done("afterSpend");
    }

    // ───────────────────────────── helpers ─────────────────────────────

    /// The fixture was made for this pool and this chain (extHash binds both).
    function _bound(string memory json, ShieldedPoolV2 pool) internal view {
        require(vm.parseJsonAddress(json, ".addresses.pool") == address(pool), "fixture is bound to another pool");
        require(vm.parseJsonUint(json, ".chainId") == block.chainid, "fixture is bound to another chain");
    }

    function _check(string memory name, bool ok) internal {
        if (ok) console2.log(string.concat("PASS  ", name));
        else {
            ++failures;
            console2.log(string.concat("FAIL  ", name));
        }
    }

    function _done(string memory phase) internal view {
        console2.log(string.concat(phase, ": ", failures == 0 ? "ALL PASS" : "FAILURES"));
        require(failures == 0, string.concat(phase, ": a case failed"));
    }

    /// Sends T from an outside account with a bounded gas (a bad point makes a precompile fail, which burns what it is given).
    function _try(ShieldedPoolV2 pool, ShieldedPoolV2.Transaction memory t) internal returns (bool ok, bytes4 sel) {
        vm.prank(vm.addr(K4));
        bytes memory ret;
        (ok, ret) = address(pool).call{gas: 20_000_000}(abi.encodeCall(ShieldedPoolV2.transact, (t)));
        sel = ret.length >= 4 ? bytes4(ret) : bytes4(0);
    }

    function _refused(string memory name, ShieldedPoolV2 pool, ShieldedPoolV2.Transaction memory t, bytes4 want) internal {
        (bool ok, bytes4 sel) = _try(pool, t);
        _check(string.concat("refused: ", name), !ok && sel == want);
        if (ok || sel != want) {
            console2.log("  accepted?", ok);
            console2.log("  error selector");
            console2.logBytes4(sel);
        }
    }

    function _reverts(string memory name, address to, uint256 gas_, bytes4 why) internal {
        vm.prank(vm.addr(K4));
        (bool ok, bytes memory ret) = to.call{gas: gas_}(abi.encodeCall(DualMode.tripDead, ()));
        _check(string.concat("reverts as it should: ", name), !ok && ret.length >= 4 && bytes4(ret) == why);
    }

    /// Each leg alone on the deployed contracts, on the exact statement the pool computes, then DualMode (read-only calls).
    function _legs(DeployPoolV2.Suite memory s, bytes memory proof, uint256[8] memory pub) internal {
        bytes memory blsPart = _slice(proof, 1, 512);
        bytes memory packet = _slice(proof, BLS_END, proof.length - BLS_END);
        _check("BLS12-381 leg accepts (the ceremony verifier at the deployed address)", TransactVerifier(s.bls).verifyProof(blsPart, pub));
        (bool ok, bytes memory ret) = s.garnish.staticcall(bytes.concat(abi.encodePacked(pub), packet));
        _check("garnish v2 leg accepts (raw runtime at the deployed address)", ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1);
        _check("DualMode accepts (both legs)", DualMode(s.verifier).verifyProof(proof, pub));
    }

    function _tx(string memory json) internal pure returns (ShieldedPoolV2.Transaction memory t) {
        t.proof = vm.parseJsonBytes(json, ".proof");
        t.root = vm.parseJsonUint(json, ".tx.root");
        t.asset = vm.parseJsonUint(json, ".tx.asset");
        uint256[] memory nf = vm.parseJsonUintArray(json, ".tx.nf");
        uint256[] memory out = vm.parseJsonUintArray(json, ".tx.out");
        t.nf = [nf[0], nf[1]];
        t.out = [out[0], out[1]];
        t.recipient = vm.parseJsonAddress(json, ".tx.recipient");
        t.exit = uint64(vm.parseJsonUint(json, ".tx.exit"));
        t.relayer = vm.parseJsonAddress(json, ".tx.relayer");
        t.fee = uint64(vm.parseJsonUint(json, ".tx.fee"));
        t.caller = vm.parseJsonAddress(json, ".tx.caller");
        t.memo0 = vm.parseJsonBytes(json, ".tx.memo0");
        t.memo1 = vm.parseJsonBytes(json, ".tx.memo1");
        t.exitData = vm.parseJsonBytes(json, ".tx.exitData");
    }

    function _pub(string memory json) internal pure returns (uint256[8] memory p) {
        uint256[] memory a = vm.parseJsonUintArray(json, ".pub");
        for (uint256 i; i < 8; ++i) p[i] = a[i];
    }

    function _slice(bytes memory b, uint256 from, uint256 len) internal pure returns (bytes memory out) {
        require(from + len <= b.length, "slice");
        out = new bytes(len);
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(add(b, 32), from), len)
        }
    }
}
