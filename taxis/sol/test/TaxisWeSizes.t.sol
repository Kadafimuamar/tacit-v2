// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {TaxisWeGateTest} from "./TaxisWeGate.t.sol";
import {TaxisWeGate} from "../src/TaxisWeGate.sol";
import {TaxisLocks} from "../src/TaxisLocks.sol";
import {TaxisLock} from "taxis-vault/TaxisLock.sol";

/// A gate of several sizes: a reservation names one of them, and a payment of exactly that size issues the lock. Every
/// test of the base suite runs on this gate too, with its largest size.
contract TaxisWeSizesTest is TaxisWeGateTest {
    uint64 constant SMALL = SIZE / 10;

    function sizeList() internal pure override returns (uint64[] memory s) {
        s = new uint64[](2);
        s[0] = SIZE;
        s[1] = SMALL;
    }

    function list(uint64 a, uint64 b) internal pure returns (uint64[] memory s) {
        s = new uint64[](2);
        s[0] = a;
        s[1] = b;
    }

    function build(uint64[] memory s) internal returns (TaxisWeGate) {
        TaxisLocks l = locksForNext();
        return new TaxisWeGate(GENESIS, l, s, makerList(), GATE, words(), PER_DAY, mintWait(), 1, terms(), version());
    }

    function refusedSizes(uint64[] memory s, bytes4 why) internal {
        TaxisLocks l = locksForNext();
        vm.expectRevert(why);
        new TaxisWeGate(GENESIS, l, s, makerList(), GATE, words(), PER_DAY, mintWait(), 1, terms(), version());
    }

    /// reserve `key` for `who` and a payment of the smaller size
    function reserveSmall(bytes32 key, address who) internal {
        gate.reserve(key, who, 0, SMALL, address(tac), type(uint256).max);
    }

    function test_the_gate_names_its_sizes_largest_first() public view {
        require(gate.size() == SIZE && gate.sizeCount() == 2, "two sizes, and `size` is the largest");
        require(gate.sizes(0) == SIZE && gate.sizes(1) == SMALL, "in order");
    }

    function test_a_reservation_of_a_smaller_size_issues_a_lock_of_that_size() public {
        reserveSmall(ONE, ALICE);
        (address r, uint64 named,) = gate.reservationOf(ONE);
        require(r == ALICE && named == SMALL, "the reservation names its size");
        bytes32 pid = deposit(ONE, pays(ONE, SMALL, "a small coin", ALICE));
        uint256 id = gate.nftOf(ONE);
        require(id != 0 && nft.ownerOf(id) == ALICE, "issued to the reserved account");
        require(nft.record(id).sats == SMALL, "the NFT is of what was paid");
        (address to, uint64 sats,) = gate.paymentOf(pid);
        require(to == ALICE && sats == SMALL, "and so is the payment's record");
        require(gate.depositCount() == 1, "it takes one of the day's places, like any other");
    }

    function test_locks_of_two_sizes_are_one_token_in_the_vault() public {
        reserveSmall(ONE, ALICE);
        deposit(ONE, pays(ONE, SMALL, "a small coin", ALICE));
        uint256 small = gate.nftOf(ONE);
        uint256 large = fill(ALICE, TWO);
        uint256 cls = gate.CLASS();
        require(nft.record(small).classId == cls && nft.record(large).classId == cls, "one class");
        matured();
        uint256[2] memory ids = [small, large];
        for (uint256 i; i < 2; ++i) {
            vm.prank(ALICE);
            nft.approve(address(vault), ids[i]);
            vm.prank(ALICE);
            vault.deposit(ids[i]);
        }
        require(vault.balanceOf(ALICE, cls) == uint256(SIZE) + SMALL, "a unit for each satoshi of either");
        require(vault.lockedSats(cls) == uint256(SIZE) + SMALL, "and the vault holds that many");
    }

    /// only the reserved size issues: not the gate's other size, and not an amount beside either
    function test_a_payment_of_another_amount_issues_nothing() public {
        reserveFor(ONE, ALICE, 0);
        uint64[6] memory large = [SMALL, SMALL - 1, SMALL + 1, SIZE - SMALL, SMALL * 2, SIZE + SMALL];
        for (uint256 i; i < large.length; ++i) {
            refused(ONE, pays(ONE, large[i], string(abi.encodePacked("odd", i)), ALICE), TaxisWeGate.WrongAmount.selector);
        }
        reserveSmall(TWO, ALICE);
        uint64[4] memory small = [SIZE, SMALL - 1, SMALL + 1, SIZE + SMALL];
        for (uint256 i; i < small.length; ++i) {
            refused(TWO, pays(TWO, small[i], string(abi.encodePacked("even", i)), ALICE), TaxisWeGate.WrongAmount.selector);
        }
        require(gate.nftOf(ONE) == 0 && gate.nftOf(TWO) == 0 && gate.depositCount() == 0, "nothing issued");
    }

    /// Seat review 3: while a reservation named no size, a smaller payment by somebody else that named it, finalized
    /// first, issued the reserver's lock for a tenth of what the reserver then paid into it.
    function test_a_smaller_payment_by_another_does_not_issue_the_reservers_lock() public {
        reserveFor(ONE, ALICE, 0);
        refused(ONE, pays(ONE, SMALL, "another's small coin", ALICE), TaxisWeGate.WrongAmount.selector);
        deposit(ONE, pays(ONE, SIZE, "the reserver's coin", ALICE));
        require(nft.record(gate.nftOf(ONE)).sats == SIZE, "the lock issues for what its reserver paid");
    }

    function test_a_size_the_gate_does_not_have_is_not_reserved() public {
        uint64[4] memory bad = [uint64(0), SMALL - 1, SIZE + 1, SIZE - SMALL];
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(TaxisWeGate.WrongAmount.selector);
            gate.reserve(ONE, ALICE, 0, bad[i], address(tac), type(uint256).max);
        }
        (address none,,) = gate.reservationOf(ONE);
        require(none == address(0), "nothing reserved");
        // the largest may be named too, and is what a reservation that names none is of
        gate.reserve(ONE, ALICE, 0, SIZE, address(tac), type(uint256).max);
        gate.reserve(TWO, ALICE, 0, address(tac), type(uint256).max);
        (, uint64 one,) = gate.reservationOf(ONE);
        (, uint64 two,) = gate.reservationOf(TWO);
        require(one == SIZE && two == SIZE, "the largest, named or not");
    }

    function test_a_lock_issues_once() public {
        reserveSmall(ONE, ALICE);
        deposit(ONE, pays(ONE, SMALL, "a small coin", ALICE));
        refused(ONE, pays(ONE, SMALL, "a second small coin", ALICE), TaxisWeGate.AlreadyMinted.selector);
        require(nft.record(gate.nftOf(ONE)).sats == SMALL && gate.depositCount() == 1, "the lock is the first payment's");
    }

    function test_the_sizes_fall_and_none_is_zero() public {
        refusedSizes(new uint64[](0), TaxisWeGate.Zero.selector);
        refusedSizes(list(SIZE, 0), TaxisWeGate.Zero.selector);
        refusedSizes(oneSize(0), TaxisWeGate.Zero.selector);
        refusedSizes(list(SIZE, SIZE), TaxisWeGate.BadSize.selector);
        refusedSizes(list(SMALL, SIZE), TaxisWeGate.BadSize.selector);
        refusedSizes(list(2_100_000_000_000_001, SIZE), TaxisWeGate.BadSize.selector);
        uint64[] memory nine = new uint64[](9);
        for (uint256 i; i < 9; ++i) {
            nine[i] = uint64(900 - i);
        }
        refusedSizes(nine, TaxisWeGate.BadSize.selector);
        uint64[] memory eight = new uint64[](8);
        for (uint256 i; i < 8; ++i) {
            eight[i] = uint64(800 - i);
        }
        TaxisWeGate g = build(eight);
        require(g.sizeCount() == 8 && g.size() == 800 && g.sizes(7) == 793, "eight is the most");
    }
}
