// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {SeatFixture} from "./SeatFixture.sol";
import {TaxisSeatDraw} from "../src/TaxisSeatDraw.sol";
import {TaxisLock} from "taxis-vault/TaxisLock.sol";
import {TaxisVault} from "taxis-vault/TaxisVault.sol";

/// A listed lock's deposit is the makers' only once it is reserved or its asker had time to; a taint waives no wait
/// and no bench; and a lock known to be tainted backs no vault unit.
contract TaxisSeatDepositTest is SeatFixture {
    function four() internal {
        crew(3, 6);
        require(drawn(1, RAND), "drawn");
    }

    function expose_(uint256 slot) internal {
        bytes32 m = sha256(abi.encodePacked("tacit-taxis/exposed/v1", block.chainid, address(gate), S[1], uint8(slot), BOB));
        bytes memory proof = sign(scalar(S[1], slot), m);
        vm.prank(BOB);
        gate.expose(S[1], slot, proof);
    }

    function test_the_deposit_is_held_until_the_reservation() public {
        four();
        bytes32 key = listed(S[1]);
        require(draw.eachOf(S[1]) == 0 && tac.balanceOf(address(draw)) == DEPOSIT, "held");
        vm.expectRevert(TaxisSeatDraw.Nothing.selector);
        draw.claim(S[1], 1);
        asAsker(ALICE);
        uint256 fee = gate.fee();
        vm.prank(ALICE);
        gate.reserve(key, ALICE, 0, address(tac), fee);
        require(draw.eachOf(S[1]) == DEPOSIT / 4 + fee / 8, "the deposit and half the fee");
        vm.expectRevert(TaxisSeatDraw.NotListed.selector);
        draw.settle(S[1]);
    }

    function test_a_member_that_exposes_a_listed_lock_gets_nothing_of_the_deposit() public {
        four();
        listed(S[1]);
        uint256 had = tac.balanceOf(ALICE);
        expose_(1);
        draw.settle(S[1]);
        require(tac.balanceOf(ALICE) == had + DEPOSIT && draw.eachOf(S[1]) == 0, "the asker has it back");
        vm.expectRevert(TaxisSeatDraw.NotListed.selector);
        draw.settle(S[1]);
    }

    function test_an_unreserved_lock_pays_its_members_after_the_wait() public {
        four();
        listed(S[1]);
        uint256 at = block.number;
        toBlock(at + LIST_BLOCKS);
        vm.expectRevert(TaxisSeatDraw.TooSoon.selector);
        draw.settle(S[1]);
        advance(1);
        draw.settle(S[1]);
        require(draw.eachOf(S[1]) == DEPOSIT / 4 && draw.claim(S[1], 1) == DEPOSIT / 4, "paid");
    }

    function test_a_taint_waives_no_wait_and_no_bench() public {
        four();
        address[] memory h = holdersOf(S[1]);
        shareAs(S[1], 0);
        shareAs(S[1], 2);
        expose_(2);
        vm.expectRevert(TaxisSeatDraw.TooSoon.selector);
        draw.drop(S[1]);
        (,, uint256 at,,) = draw.lockOf(S[1]);
        toBlock(at + SHARE_BLOCKS + 1);
        draw.drop(S[1]);
        require(draw.benchFrom(h[1]) != 0 && draw.benchFrom(h[3]) != 0, "those with no share are benched");
    }

    function test_a_tainted_lock_backs_no_unit() public {
        four();
        uint256 id = fill(ALICE, listed(S[1]));
        expose_(2);
        require(gate.taintedSeed(S[1]), "tainted");
        vm.warp(block.timestamp + 30 days);
        TaxisLock nft = gate.lock();
        TaxisVault vault = gate.vault();
        vm.prank(ALICE);
        nft.approve(address(vault), id);
        vm.expectRevert(TaxisVault.Ineligible.selector);
        vm.prank(ALICE);
        vault.deposit(id);
        require(gate.lock().ownerOf(id) == ALICE, "still its owner's to redeem");
    }
}
