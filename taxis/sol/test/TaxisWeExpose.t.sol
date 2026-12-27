// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {TaxisWeGateTest} from "./TaxisWeGate.t.sol";
import {TaxisWeGate} from "../src/TaxisWeGate.sol";

/// `expose`: a share its maker was to forget, shown to be still held by a signature made with it, before the seed is
/// redeemed. The maker shares into no further lock (so the gate makes no new lock), the seed never lists, and a listed
/// lock not yet reserved is reserved for `BURN`. The maker keeps the fees credited to it. No collateral is involved: the
/// gate only refuses. The base's tests run here too.
contract TaxisWeExposeTest is TaxisWeGateTest {
    bytes32 constant SEED_THREE = keccak256("seed three");

    event ShareExposed(bytes32 indexed seed, address indexed maker, address indexed by);

    /// what an exposure signs, laid out here from its parts
    function exposeChallenge(bytes32 seed, uint256 slot, address by) internal view returns (bytes32) {
        return sha256(abi.encodePacked("tacit-taxis/exposed/v1", block.chainid, address(gate), seed, uint8(slot), by));
    }

    function proofFor(bytes32 seed, uint256 slot, address by) internal returns (bytes memory) {
        return sign(scalar(seed, slot), exposeChallenge(seed, slot, by));
    }

    function exposeAs(address by, bytes32 seed, uint256 slot) internal {
        bytes memory proof = proofFor(seed, slot, by);
        vm.prank(by);
        gate.expose(seed, slot, proof);
    }

    function test_a_held_share_is_exposed_by_anyone_who_signs_with_it() public {
        vm.expectEmit(true, true, true, true, address(gate));
        emit ShareExposed(SEED_ONE, maker(1), BOB);
        exposeAs(BOB, SEED_ONE, 1);
        require(gate.exposed(maker(1)) && gate.seedExposed(SEED_ONE), "the maker and the seed are on record");
        require(!gate.exposed(maker(0)) && !gate.exposed(maker(2)) && !gate.seedExposed(SEED_TWO), "the others are not");
        (address to,,) = gate.reservationOf(ONE);
        require(to == gate.BURN(), "the exposed lock is closed to payments");
        (address two,,) = gate.reservationOf(TWO);
        require(two == address(0), "another lock is untouched");
    }

    function test_a_proof_names_its_sender_so_a_copy_seen_in_flight_is_worthless() public {
        bytes memory proof = proofFor(SEED_ONE, 1, BOB);
        vm.prank(ALICE);
        vm.expectRevert(TaxisWeGate.BadShare.selector);
        gate.expose(SEED_ONE, 1, proof);
    }

    function test_a_signature_by_another_key_for_another_seed_or_gate_is_refused() public {
        bytes memory wrongKey = sign(scalar(SEED_ONE, 2), exposeChallenge(SEED_ONE, 1, BOB));
        vm.prank(BOB);
        vm.expectRevert(TaxisWeGate.BadShare.selector);
        gate.expose(SEED_ONE, 1, wrongKey);
        bytes memory otherSeed = sign(scalar(SEED_ONE, 1), exposeChallenge(SEED_TWO, 1, BOB));
        vm.prank(BOB);
        vm.expectRevert(TaxisWeGate.BadShare.selector);
        gate.expose(SEED_ONE, 1, otherSeed);
        bytes memory otherGate = sign(
            scalar(SEED_ONE, 1),
            sha256(abi.encodePacked("tacit-taxis/exposed/v1", block.chainid, address(0xbeef), SEED_ONE, uint8(1), BOB))
        );
        vm.prank(BOB);
        vm.expectRevert(TaxisWeGate.BadShare.selector);
        gate.expose(SEED_ONE, 1, otherGate);
    }

    function test_the_share_proof_of_possession_is_not_an_exposure() public {
        (, bytes memory pop) = shareOf(SEED_ONE, 1);
        vm.prank(BOB);
        vm.expectRevert(TaxisWeGate.BadShare.selector);
        gate.expose(SEED_ONE, 1, pop);
    }

    function test_a_slot_with_no_share_or_past_the_makers_is_refused() public {
        vm.prank(BOB);
        vm.expectRevert(TaxisWeGate.Incomplete.selector);
        gate.expose(SEED_THREE, 0, new bytes(64));
        vm.prank(BOB);
        vm.expectRevert(TaxisWeGate.Incomplete.selector);
        gate.expose(SEED_ONE, MAKERS, new bytes(64));
    }

    function test_an_exposed_lock_takes_no_reservation_and_others_still_do() public {
        exposeAs(BOB, SEED_ONE, 0);
        vm.expectRevert(TaxisWeGate.AlreadyReserved.selector);
        gate.reserve(ONE, ALICE, 0, address(tac), type(uint256).max);
        gate.reserve(TWO, ALICE, 0, address(tac), type(uint256).max);
    }

    function test_a_reservation_made_before_the_exposure_is_kept() public {
        gate.reserve(ONE, ALICE, 0, address(tac), type(uint256).max);
        exposeAs(BOB, SEED_ONE, 0);
        (address to,,) = gate.reservationOf(ONE);
        require(to == ALICE, "the payer's reservation stands; the exposure is on record in the event");
    }

    function test_an_exposed_maker_can_no_longer_share_so_no_new_lock_is_made() public {
        exposeAs(BOB, SEED_ONE, 0);
        (bytes memory point, bytes memory pop) = shareOf(SEED_THREE, 0);
        vm.prank(maker(0));
        vm.expectRevert(TaxisWeGate.Exposed.selector);
        gate.share(SEED_THREE, point, pop, "ipfs://ciphertext", 0);
        // the others can still share, but the lock never completes without the exposed maker's share
        shareAs(1, SEED_THREE, 0);
        shareAs(2, SEED_THREE, 0);
        vm.expectRevert(TaxisWeGate.Incomplete.selector);
        gate.list(SEED_THREE, bytes32(uint256(1)));
    }

    function test_an_exposed_maker_keeps_the_fees_credited_to_it_and_so_do_the_others() public {
        gate.reserve(TWO, ALICE, 0, address(tac), type(uint256).max);
        exposeAs(BOB, SEED_ONE, 2);
        uint256 before = tac.balanceOf(maker(2));
        vm.prank(maker(2));
        gate.takeFees(address(tac));
        require(tac.balanceOf(maker(2)) > before, "nothing is stranded in the gate");
        vm.prank(maker(0));
        gate.takeFees(address(tac));
    }

    function test_a_redeemed_seed_cannot_be_exposed_since_opening_it_reveals_every_share() public {
        uint256 id = fill(ALICE, ONE);
        redeemAs(ALICE, id);
        bytes memory proof = proofFor(SEED_ONE, 1, BOB);
        vm.prank(BOB);
        vm.expectRevert(TaxisWeGate.AlreadyRedeemed.selector);
        gate.expose(SEED_ONE, 1, proof);
        require(!gate.exposed(maker(1)), "the maker is untouched");
    }

    function test_an_exposed_seed_whose_shares_are_all_in_is_never_listed() public {
        for (uint256 i; i < MAKERS; ++i) {
            shareAs(i, SEED_THREE, 0);
        }
        exposeAs(BOB, SEED_THREE, 0);
        vm.expectRevert(TaxisWeGate.Exposed.selector);
        gate.list(SEED_THREE, bytes32(uint256(1)));
    }

    function test_exposing_twice_is_harmless() public {
        exposeAs(BOB, SEED_ONE, 1);
        exposeAs(ALICE, SEED_TWO, 1);
        require(gate.exposed(maker(1)), "still out");
        (address two,,) = gate.reservationOf(TWO);
        require(two == gate.BURN(), "the second lock is closed too");
    }
}
