// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {TaxisWeGateTest} from "./TaxisWeGate.t.sol";
import {TaxisWeGate} from "../src/TaxisWeGate.sol";
import {TaxisLocks} from "../src/TaxisLocks.sol";
import {TaxisGate} from "taxis-vault/TaxisGate.sol";

/// kind 2 (taxis/STATEMENT-v2.md): a lock names a version of what it rests on and the time from which it is at risk,
/// in the statement it is encrypted under, and its redeemer's key is a hash, recorded with `redeemCommit`. Every gate
/// test that is not about kind 1's signature runs here against a kind 2 gate, through the base's hooks; what is kind 2's
/// own is below.
contract TaxisWeGateV2Test is TaxisWeGateTest {
    uint16 constant LOCK_VERSION = 1;
    /// the redeemer's secret `r`: kind 2's key is `sha256("tacit-taxis/redeem/v2" ‖ S ‖ r)`
    bytes32 constant R = 0x0303030303030303030303030303030303030303030303030303030303030303;
    bytes32 constant SEED_RUST = keccak256("seed rust");

    // ---- the hooks: what is kind 2's in the base's tests ----

    function version() internal pure override returns (TaxisWeGate.Version memory) {
        return TaxisWeGate.Version({kind: 2, lockVersion: LOCK_VERSION, horizon: uint64(HORIZON)});
    }

    /// S for a gate and a seed, laid out here from its parts: the tag, kind 2 and its 70 bytes, the chain, the gate, the
    /// seed, the lock version and the horizon, little-endian
    function statementOf(address pool, bytes32 seed) internal pure override returns (bytes memory) {
        return abi.encodePacked(
            "tacit-taxis-statement-v2",
            hex"02000000",
            hex"46000000",
            bytes8(0x697a000000000000),
            pool,
            seed,
            hex"0100",
            hex"80d8db7000000000"
        );
    }

    /// the key of a lock, made from the redeemer's secret
    function keyFor(bytes32 seed) internal view returns (bytes32) {
        return sha256(abi.encodePacked("tacit-taxis/redeem/v2", statementOf(address(gate), seed), R));
    }

    function redeemKey() internal view override returns (bytes32) {
        return keyFor(SEED_ONE);
    }

    /// kind 2 takes no signature
    function redeemArgs(uint256, uint256, uint64) internal view override returns (bytes32 k, bytes32 rx, bytes32 s) {
        return (redeemKey(), bytes32(0), bytes32(0));
    }

    function holderArgs(address, uint64) internal view override returns (bytes32 k, bytes32 rx, bytes32 s) {
        return (redeemKey(), bytes32(0), bytes32(0));
    }

    function redeemRaw(uint256 id, bytes32 k, uint64 expiry, bytes32, bytes32) internal override {
        gate.redeemCommit(id, expiry, k);
    }

    function commits() internal pure override returns (bool) {
        return true;
    }

    // ---- the statement, as bytes ----

    /// the same two known answers `tests/burn_v2.rs` pins in Rust, computed apart in Python from the layout in
    /// taxis/STATEMENT-v2.md: chain 31337, a gate at 0x5991…, the seed 0xab repeated, version 1, horizon 2030-01-01
    function test_the_statement_and_the_key_have_known_answers() public pure {
        address pool = 0x5991A2dF15A8F6A256D3Ec51E99254Cd3fb576A9;
        bytes32 seed = 0xabababababababababababababababababababababababababababababababab;
        bytes memory s = statementOf(pool, seed);
        bytes memory want =
            hex"74616369742d74617869732d73746174656d656e742d76320200000046000000697a0000000000005991a2df15a8f6a256d3ec51e99254cd3fb576a9abababababababababababababababababababababababababababababababab010080d8db7000000000";
        require(s.length == 102 && keccak256(s) == keccak256(want), "S");
        require(
            sha256(abi.encodePacked("tacit-taxis/redeem/v2", s, bytes32(R)))
                == 0xda0b452199d955737b44617c64e946cbd16d65da82c5138067379fa792fd6f14,
            "the key of r = 0x03 repeated"
        );
    }

    /// the gate builds that statement itself, from its own address, its version and its horizon
    function test_the_gate_builds_the_statement_it_names() public view {
        bytes memory s = gate.gateValues(SEED_ONE);
        require(s.length == 102, "24 + 8 + 70");
        require(keccak256(s) == keccak256(statementOf(address(gate), SEED_ONE)), "laid out as the spec has it");
        require(gate.KIND() == 2 && gate.LOCK_VERSION() == LOCK_VERSION && gate.HORIZON() == HORIZON, "named at deploy");
        // another seed is another statement, and so another key
        require(keccak256(gate.gateValues(SEED_TWO)) != keccak256(s), "per seed");
        require(keyFor(SEED_ONE) != keyFor(SEED_TWO), "a key made for one lock is no key for another");
    }

    // ---- the version is checked at deploy ----

    /// a gate of this version on a locks contract made for it (made before any revert is expected: it is a call too)
    function gateOver(TaxisLocks l, TaxisWeGate.Version memory v) internal returns (TaxisWeGate) {
        return new TaxisWeGate(GENESIS, l, sizeList(), makerList(), GATE, words(), PER_DAY, mintWait(), 1, terms(), v);
    }

    function gateWith(TaxisWeGate.Version memory v) internal returns (TaxisWeGate) {
        return gateOver(locksForNext(), v);
    }

    function test_the_version_is_checked() public {
        // kind 1 has neither a version nor a horizon; kind 2 has both; no other kind is a kind
        TaxisWeGate.Version[6] memory bad = [
            TaxisWeGate.Version(0, 0, 0),
            TaxisWeGate.Version(3, 1, 1),
            TaxisWeGate.Version(1, 1, 0),
            TaxisWeGate.Version(1, 0, 1),
            TaxisWeGate.Version(2, 0, 1),
            TaxisWeGate.Version(2, 1, 0)
        ];
        for (uint256 i; i < bad.length; ++i) {
            TaxisLocks l = locksForNext();
            vm.expectRevert(TaxisWeGate.BadVersion.selector);
            gateOver(l, bad[i]);
        }
        TaxisWeGate one = gateWith(TaxisWeGate.Version(1, 0, 0));
        require(one.KIND() == 1 && one.LOCK_VERSION() == 0 && one.HORIZON() == 0, "kind 1");
        TaxisWeGate two = gateWith(TaxisWeGate.Version(2, 7, 1234));
        require(two.KIND() == 2 && two.LOCK_VERSION() == 7 && two.HORIZON() == 1234, "kind 2");
        // the version and the horizon are in the statement, and each kind has its own length
        require(one.gateValues(SEED_ONE).length == 92 && two.gateValues(SEED_ONE).length == 102, "60 and 70 bytes of parameters");
        require(keccak256(one.gateValues(SEED_ONE)) != keccak256(two.gateValues(SEED_ONE)), "not one statement");
    }

    // ---- redeeming: each kind refuses the other's ----

    /// a good BIP-340 redeem is a redeem the gate program could never open, whatever the key: a kind 2 gate refuses it
    function test_redeem_is_refused_by_a_kind_2_gate() public {
        uint256 id = fill(ALICE, ONE);
        uint64 expiry = uint64(block.timestamp + 1 days);
        (bytes32 k, bytes32 rx, bytes32 s) = signedArgs(id, RD, expiry);
        vm.prank(ALICE);
        vm.expectRevert(TaxisWeGate.WrongKind.selector);
        gate.redeem(id, k, expiry, rx, s);
        require(nft.ownerOf(id) == ALICE && gate.redeemKeyOf(SEED_ONE) == 0, "kept, and no key recorded");
        // and the commit is taken
        redeemAs(ALICE, id);
        require(nft.balanceOf(ALICE) == 0 && gate.redeemKeyOf(SEED_ONE) == redeemKey(), "redeemed");
    }

    /// a kind 1 gate has no hash key: a key it took from `redeemCommit` was never proved to be anything
    function test_redeemCommit_is_refused_by_a_kind_1_gate() public {
        TaxisWeGate one = gateWith(TaxisWeGate.Version(1, 0, 0));
        vm.prank(ALICE);
        vm.expectRevert(TaxisWeGate.WrongKind.selector);
        one.redeemCommit(1, uint64(block.timestamp + 1 days), bytes32(uint256(1)));
    }

    /// no curve and no signature stand behind a hash key: any 32 bytes but zero are a key, and the lock is burned once
    function test_a_hash_key_is_any_nonzero_value() public {
        uint256 one = fill(ALICE, ONE);
        uint256 two = fill(BOB, TWO);
        uint64 expiry = uint64(block.timestamp + 1 days);
        // x = 7 is no point's x, and the maximum is above the field: kind 1 refuses both, kind 2 takes them
        vm.prank(ALICE);
        gate.redeemCommit(one, expiry, bytes32(uint256(7)));
        vm.prank(BOB);
        gate.redeemCommit(two, expiry, bytes32(type(uint256).max));
        require(gate.redeemKeyOf(SEED_ONE) == bytes32(uint256(7)), "as given");
        require(gate.redeemKeyOf(SEED_TWO) == bytes32(type(uint256).max), "as given");
        // at the mapping in slot 7, by seed, where the gate program reads it
        require(vm.load(address(gate), keccak256(abi.encode(SEED_ONE, uint256(7)))) == bytes32(uint256(7)), "slot 7");
        require(nft.balanceOf(ALICE) == 0 && nft.balanceOf(BOB) == 0, "both burned");
    }

    /// the owner of the moment commits: after the NFT moves, the one who held it is refused
    function test_the_owner_of_the_moment_commits() public {
        uint256 id = fill(ALICE, ONE);
        uint64 expiry = uint64(block.timestamp + 1 days);
        bytes32 k = redeemKey();
        vm.prank(ALICE);
        nft.transferFrom(ALICE, BOB, id);
        vm.prank(ALICE);
        vm.expectRevert(TaxisGate.NotOwner.selector);
        gate.redeemCommit(id, expiry, k);
        redeemAs(BOB, id);
        require(gate.redeemKeyOf(SEED_ONE) == k, "the new owner commits");
    }

    // ---- nothing here is enforced by the horizon ----

    /// the horizon says when a lock is at risk, and the gate enforces nothing by it: a late redeemer must still be able to
    /// open (taxis/DESIGN-gate.md, kind 2)
    function test_nothing_is_enforced_past_the_horizon() public {
        uint256 id = fill(ALICE, ONE);
        vm.warp(uint256(HORIZON) + 365 days);
        bytes32 seed = keccak256("past the horizon");
        shareAll(seed, outputKey(seed));
        require(gate.outputKeyOf(seed) == outputKey(seed), "still lists");
        redeemAs(ALICE, id);
        require(nft.balanceOf(ALICE) == 0 && gate.redeemKeyOf(SEED_ONE) == redeemKey(), "still redeems");
    }

    // ---- a share made for kind 1's statement ----

    /// the share the Rust maker made over kind 1's header for this seed, at the address this gate is at, is no share of a
    /// kind 2 gate: the statement is in the header the share signs
    function test_a_share_made_for_kind_1_is_refused() public {
        bytes memory point = hex"026db3acb18b64f526fea70dd09fa1615f19e56a6591d0eef627543863aa99276d";
        bytes memory proof = hex"f67bfde90e31e25bd342df08bf2ec56ea472db8ed181f452fe25aa58e2652e8c957a5f26d24b8f7269103b2ecdb8048e5e5b0bae3493388620f6f1c0baba628d";
        vm.prank(maker(0));
        vm.expectRevert(TaxisWeGate.BadShare.selector);
        gate.share(SEED_RUST, point, proof, "ipfs://ciphertext", 0);
    }
}
