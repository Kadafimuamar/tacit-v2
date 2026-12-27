// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {SeatFixture} from "./SeatFixture.sol";
import {StandInTac} from "./TaxisWeGate.t.sol";
import {TaxisSeatDraw, ISeats, ISeatToken, SeatTerms} from "../src/TaxisSeatDraw.sol";
import {TaxisSeatGate} from "../src/TaxisSeatGate.sol";
import {TaxisWeGate} from "../src/TaxisWeGate.sol";
import {TaxisLocks} from "../src/TaxisLocks.sol";
import {FeeTerms} from "../src/FeeTerms.sol";
import {Secp256k1} from "../src/Secp256k1.sol";
import {TaxisLock} from "taxis-vault/TaxisLock.sol";

/// `TaxisSeatGate`: a share comes checked and from a drawn maker, a lock is listed only complete and under the key its
/// shares add up to, a reservation's fee goes to the lock's own makers, a kept share ends the lock and its holder's
/// part in the draw, and a listed lock mints and is redeemed as any `TaxisWeGate` lock.
contract TaxisSeatGateTest is SeatFixture {

    event Shared(bytes32 indexed seed, address indexed maker, bytes32 x, uint8 prefix, string uri);
    event ShareExposed(bytes32 indexed seed, address indexed maker, address indexed by);

    uint64 constant SMALL = SIZE / 10;

    /// every test here runs on a gate of two sizes
    function sizeList() internal pure override returns (uint64[] memory s) {
        s = new uint64[](2);
        s[0] = SIZE;
        s[1] = SMALL;
    }

    /// a lock of the house and three holders, drawn in epoch 101
    function four(uint256 k) internal {
        crew(3, 6);
        require(drawn(k, RAND), "drawn");
        require(draw.countOf(S[k]) == 4, "the house's maker and three more");
    }

    /// what an exposure signs, laid out here from its parts
    function exposeAs(address by, bytes32 seed, uint256 slot) internal {
        bytes32 m = sha256(abi.encodePacked("tacit-taxis/exposed/v1", block.chainid, address(gate), seed, uint8(slot), by));
        bytes memory proof = sign(scalar(seed, slot), m);
        vm.prank(by);
        gate.expose(seed, slot, proof);
    }

    // ── the deploy ──

    function test_the_gate_is_one_draws_and_kind_2() public {
        require(address(gate.DRAW()) == address(draw) && draw.GATE() == address(gate), "each names the other");
        require(gate.makerCount() == 2 && gate.makers(0) == address(draw) && gate.makers(1) == address(1), "the stand-ins");
        require(gate.KIND() == 2 && gate.CHECKED_BYTES() == 1041, "kind 2, and a checked share's length");

        // kind 1
        address place = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 2);
        TaxisLocks l = new TaxisLocks(relay, 1, 0, place);
        TaxisSeatDraw d = new TaxisSeatDraw(ISeats(SEATS_AT), place, ISeatToken(address(tac)), seatTerms());
        vm.expectRevert(TaxisWeGate.BadVersion.selector);
        new TaxisSeatGate(
            GENESIS, l, d, sizeList(), placeholders(d), GATEKEY, words(), PER_DAY, 0, 1, feeTerms(),
            TaxisWeGate.Version({kind: 1, lockVersion: 0, horizon: 0}),
            address(0),
            address(0)
        );

        // other makers than the draw and the account 1
        address[] memory m = new address[](2);
        m[0] = address(1);
        m[1] = address(2);
        refuseGate(m, TaxisWeGate.BadMakers.selector);
        m = new address[](3);
        m[1] = address(1);
        m[2] = address(2);
        refuseGate(m, TaxisWeGate.BadMakers.selector);

        // a draw that is another gate's
        place = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 2);
        l = new TaxisLocks(relay, 1, 0, place);
        d = new TaxisSeatDraw(ISeats(SEATS_AT), address(gate), ISeatToken(address(tac)), seatTerms());
        vm.expectRevert(TaxisSeatGate.BadDraw.selector);
        gateOn(l, d, placeholders(d));

        // a draw that pays in another token than the gate's fee
        StandInTac other = new StandInTac();
        place = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 2);
        l = new TaxisLocks(relay, 1, 0, place);
        d = new TaxisSeatDraw(ISeats(SEATS_AT), place, ISeatToken(address(other)), seatTerms());
        vm.expectRevert(TaxisSeatGate.BadDraw.selector);
        gateOn(l, d, placeholders(d));
    }

    /// a gate with the makers `m` is refused; a zero in the first place stands for the draw made here
    function refuseGate(address[] memory m, bytes4 why) internal {
        address place = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 2);
        TaxisLocks l = new TaxisLocks(relay, 1, 0, place);
        TaxisSeatDraw d = new TaxisSeatDraw(ISeats(SEATS_AT), place, ISeatToken(address(tac)), seatTerms());
        if (m[0] == address(0)) m[0] = address(d);
        vm.expectRevert(why);
        gateOn(l, d, m);
    }

    function test_the_class_names_the_draw() public {
        (TaxisSeatDraw d2, TaxisSeatGate g2,) = deploy(seatTerms());
        require(address(d2) != address(draw), "another draw of the same terms");
        require(g2.PROFILE() != gate.PROFILE() && g2.CLASS() != gate.CLASS(), "another profile and another class");
    }

    function test_the_plain_share_and_the_makers_fee_call_are_refused() public {
        vm.expectRevert(TaxisSeatGate.UseChecked.selector);
        gate.share(S[1], new bytes(33), new bytes(64), "", bytes32(0));
        vm.expectRevert(TaxisSeatGate.UseChecked.selector);
        gate.takeFees(address(tac));
    }

    // ── a share ──

    function test_a_share_comes_checked_from_a_drawn_maker() public {
        four(1);
        address[] memory m = makersOf(S[1]);
        bytes memory c = checkedBy(S[1], 1, scalar(S[1], 1), m[1]);
        // the gate is given the sha256 of the proof's file, never the proof
        bytes32 proofHash = proofHashOf(S[1], 1);

        // one byte short, one byte long
        bytes memory short = new bytes(1040);
        bytes memory long = new bytes(1042);
        for (uint256 i; i < 1040; ++i) {
            short[i] = c[i];
            long[i] = c[i];
        }
        long[1040] = c[1040];
        vm.expectRevert(TaxisWeGate.BadShare.selector);
        vm.prank(m[1]);
        gate.shareChecked(S[1], short, proofHash, "");
        vm.expectRevert(TaxisWeGate.BadShare.selector);
        vm.prank(m[1]);
        gate.shareChecked(S[1], long, proofHash, "");
        // a prefix that is no compressed point's
        bytes memory odd = abi.encodePacked(c);
        odd[0] = 0x04;
        vm.expectRevert(TaxisWeGate.BadShare.selector);
        vm.prank(m[1]);
        gate.shareChecked(S[1], odd, proofHash, "");
        // a proof of possession made for another sender
        vm.expectRevert(TaxisWeGate.BadShare.selector);
        vm.prank(m[2]);
        gate.shareChecked(S[1], c, proofHash, "");
        // made for another seed
        bytes memory elsewhere = checkedBy(S[2], 1, scalar(S[1], 1), m[1]);
        vm.expectRevert(TaxisWeGate.BadShare.selector);
        vm.prank(m[1]);
        gate.shareChecked(S[1], elsewhere, proofHash, "");
        // from somebody the lock was not drawn for
        bytes memory bobs = checkedBy(S[1], 1, scalar(S[1], 1), BOB);
        vm.expectRevert(TaxisSeatDraw.NotMember.selector);
        vm.prank(BOB);
        gate.shareChecked(S[1], bobs, proofHash, "");
        // from a holder, which is not its maker
        address h1 = holdersOf(S[1])[1];
        bytes memory holders = checkedBy(S[1], 1, scalar(S[1], 1), h1);
        vm.expectRevert(TaxisSeatDraw.NotMember.selector);
        vm.prank(h1);
        gate.shareChecked(S[1], holders, proofHash, "");

        vm.expectEmit(true, true, true, true, address(gate));
        emit Shared(S[1], m[1], bytes32(slice32(c, 1)), uint8(c[0]), "ipfs://file");
        vm.prank(m[1]);
        gate.shareChecked(S[1], c, proofHash, "ipfs://file");
        (bytes32 x, uint8 prefix) = gate.shares(S[1], 1);
        require(x == slice32(c, 1) && prefix == uint8(c[0]) && gate.shareCount(S[1]) == 1, "the point is on record, in its slot");
        require(draw.noteOf(S[1], 1) == keccak256(abi.encodePacked(c, proofHash)) && draw.sharedCount(S[1]) == 1, "and its note");
        // the note is over 1073 bytes: the checked share, then the sha256 of the proof's file
        require(abi.encodePacked(c, proofHash).length == 1073 && proofHash == sha256(proofOf(S[1], 1)), "what the note is of");
        require(draw.noteOf(S[1], 1) != keccak256(abi.encodePacked(c, proofOf(S[1], 1))), "not of the proof's own bytes");
        require(
            gate.shareChecked.selector == bytes4(keccak256("shareChecked(bytes32,bytes,bytes32,string)")),
            "the call takes the proof's hash"
        );

        vm.expectRevert(TaxisSeatDraw.AlreadyPut.selector);
        vm.prank(m[1]);
        gate.shareChecked(S[1], c, proofHash, "");
        // another maker with the same point, and with its negation: the same x
        bytes memory copy = checkedBy(S[1], 2, scalar(S[1], 1), m[2]);
        vm.expectRevert(TaxisWeGate.DuplicateShare.selector);
        vm.prank(m[2]);
        gate.shareChecked(S[1], copy, proofHash, "");
        bytes memory negated = checkedBy(S[1], 2, N - scalar(S[1], 1), m[2]);
        vm.expectRevert(TaxisWeGate.DuplicateShare.selector);
        vm.prank(m[2]);
        gate.shareChecked(S[1], negated, proofHash, "");
        require(draw.sharedCount(S[1]) == 1 && draw.noteOf(S[1], 2) == 0, "a refused share leaves nothing");
    }

    function slice32(bytes memory b, uint256 from) internal pure returns (bytes32 out) {
        assembly ("memory-safe") {
            out := mload(add(add(b, 0x20), from))
        }
    }

    function test_a_share_for_a_lock_not_drawn_is_refused() public {
        crew(3, 2);
        askAs(ALICE, 1);
        bytes memory c = checkedBy(S[1], 0, scalar(S[1], 0), HOUSE_MAKER);
        bytes32 proofHash = proofHashOf(S[1], 0);
        vm.expectRevert(TaxisSeatDraw.NotDrawn.selector);
        vm.prank(HOUSE_MAKER);
        gate.shareChecked(S[1], c, proofHash, "");
    }

    // ── listing ──

    function test_a_lock_is_listed_only_complete_and_under_its_own_key() public {
        four(1);
        bytes32 key = outputKey(S[1]);
        vm.expectRevert(TaxisSeatDraw.Incomplete.selector);
        gate.list(S[1], key);
        shareAll(S[1]);
        vm.expectRevert(TaxisSeatDraw.Incomplete.selector);
        gate.list(S[1], key);
        // every vouch but the last
        for (uint256 by; by < 4; ++by) {
            for (uint256 s; s < 4; ++s) {
                if (s != by && !(by == 3 && s == 2)) vouchAs(S[1], by, s);
            }
        }
        vm.expectRevert(TaxisSeatDraw.Incomplete.selector);
        gate.list(S[1], key);
        vouchAs(S[1], 3, 2);
        require(draw.complete(S[1]), "complete");
        // another key of the curve
        bytes32 other = bytes32(vm.createWallet(7).publicKeyX);
        vm.expectRevert(TaxisWeGate.NotTheKey.selector);
        gate.list(S[1], other);
        require(stateOf(S[1]) == TaxisSeatDraw.State.Drawn && gate.outputKeyOf(S[1]) == 0, "a wrong key lists nothing");

        vm.prank(BOB);
        gate.list(S[1], key);
        require(gate.outputKeyOf(S[1]) == key && gate.seedOf(key) == S[1] && gate.listedCount() == 1, "listed, by anyone");
        (,, address reserver,,) = locks.locks(key);
        require(reserver == address(gate) && stateOf(S[1]) == TaxisSeatDraw.State.Listed, "the key is the gate's");
        vm.expectRevert(TaxisWeGate.SeedListed.selector);
        gate.list(S[1], key);

        // the deposit is held, then the four members', each paid to its seat's holder
        require(draw.eachOf(S[1]) == 0, "held at the listing");
        advance(LIST_BLOCKS + 1);
        draw.settle(S[1]);
        require(draw.eachOf(S[1]) == DEPOSIT / 4 && tac.balanceOf(address(draw)) == DEPOSIT, "a quarter each");
        address[] memory h = holdersOf(S[1]);
        require(h[0] == HOUSE, "the house is a member as any other");
        for (uint256 j; j < 4; ++j) {
            require(draw.claim(S[1], j) == DEPOSIT / 4 && tac.balanceOf(h[j]) == DEPOSIT / 4, "paid");
        }
    }

    function test_a_deposit_that_does_not_divide_burns_the_rest() public {
        SeatTerms memory t = seatTerms();
        t.deposit = 10e18 + 3;
        (draw, gate, locks) = deploy(t);
        tac.approve(address(gate), type(uint256).max);
        crew(3, 2);
        tac.give(ALICE, t.deposit);
        vm.prank(ALICE);
        tac.approve(address(draw), type(uint256).max);
        vm.prank(ALICE);
        draw.ask(ALICE);
        nextEpoch();
        keepAs(RAND);
        (S[1],) = draw.draw();
        require(draw.countOf(S[1]) == 4, "four members");
        uint256 burned = tac.balanceOf(BURN);
        listed(S[1]);
        advance(LIST_BLOCKS + 1);
        draw.settle(S[1]);
        require(draw.eachOf(S[1]) == 2.5e18 && tac.balanceOf(BURN) == burned + 3, "equal parts, and the rest burned");
        require(tac.balanceOf(address(draw)) == 10e18, "what is held is what is owed");
    }

    function test_half_of_a_reservation_goes_to_the_locks_makers() public {
        four(1);
        bytes32 key = listed(S[1]);
        uint256 fee = gate.fee();
        require(fee == MIN_FEE, "the least fee");
        uint256 burned = tac.balanceOf(BURN);
        uint256 held = tac.balanceOf(address(draw));
        asAsker(ALICE);
        uint256 had = tac.balanceOf(ALICE);
        vm.prank(ALICE);
        gate.reserve(key, ALICE, 0, address(tac), fee);
        uint256 each = fee / 2 / 4;
        require(tac.balanceOf(ALICE) == had - fee, "the asker pays the fee");
        require(tac.balanceOf(address(draw)) == held + 4 * each && draw.eachOf(S[1]) == DEPOSIT / 4 + each, "half to the four");
        require(tac.balanceOf(BURN) == burned + fee - 4 * each, "the rest burned");
        require(tac.balanceOf(address(gate)) == 0, "the gate keeps nothing");
    }

    // ── a kept share ──

    function test_a_kept_share_ends_the_lock_and_its_holders_part() public {
        four(1);
        shareAll(S[1]);
        vouchAll(S[1]);
        address[] memory m = makersOf(S[1]);
        address[] memory h = holdersOf(S[1]);
        // a signature by another key shows nothing
        bytes32 msg_ = sha256(abi.encodePacked("tacit-taxis/exposed/v1", block.chainid, address(gate), S[1], uint8(2), BOB));
        bytes memory wrong = sign(scalar(S[1], 1), msg_);
        vm.expectRevert(TaxisWeGate.BadShare.selector);
        vm.prank(BOB);
        gate.expose(S[1], 2, wrong);

        vm.expectEmit(true, true, true, true, address(gate));
        emit ShareExposed(S[1], m[2], BOB);
        exposeAs(BOB, S[1], 2);
        require(gate.exposed(m[2]) && gate.seedExposed(S[1]) && draw.seedOut(S[1]), "the maker and the seed are on record");
        require(draw.outFrom(h[2]) == 102 && draw.outFrom(h[1]) == 0, "its holder is out from the next epoch");

        // complete as it is, the lock is never listed
        bytes32 key = outputKey(S[1]);
        vm.expectRevert(TaxisSeatDraw.SeedOut.selector);
        gate.list(S[1], key);
        // and is dropped as a complete lock is, after twice the vouches' time, with nobody benched
        vm.expectRevert(TaxisSeatDraw.TooSoon.selector);
        draw.drop(S[1]);
        (,, uint256 drawnAt,,) = draw.lockOf(S[1]);
        toBlock(drawnAt + 2 * LIST_BLOCKS + 1);
        draw.drop(S[1]);
        require(tac.balanceOf(ALICE) == DEPOSIT && stateOf(S[1]) == TaxisSeatDraw.State.Dead, "the asker has the deposit back");
        for (uint256 j = 1; j < 4; ++j) {
            require(draw.benchFrom(h[j]) == 0, "nobody is benched for it");
        }

        // from the next epoch its holder is in no draw: with two holders left, a lock is theirs and the house's
        require(drawn(2, RAND), "drawn");
        address[] memory h2 = holdersOf(S[2]);
        require(h2.length == 3 && !has(h2, h[2]), "without the holder whose share was kept");
    }

    function test_a_kept_share_does_not_excuse_a_missing_share() public {
        four(1);
        address[] memory h = holdersOf(S[1]);
        // the house's maker and slot 2 have shared, the other two have not, when slot 2's share is shown to be kept
        shareAs(S[1], 0);
        shareAs(S[1], 2);
        exposeAs(BOB, S[1], 2);
        vm.expectRevert(TaxisSeatDraw.SeedOut.selector);
        gate.list(S[1], bytes32(uint256(1)));
        (,, uint256 drawnAt,,) = draw.lockOf(S[1]);
        toBlock(drawnAt + SHARE_BLOCKS + 1);
        draw.drop(S[1]);
        require(tac.balanceOf(ALICE) == DEPOSIT, "the deposit back");
        require(draw.benchFrom(h[1]) != 0 && draw.benchFrom(h[3]) != 0, "those with no share are benched");
        require(draw.benchFrom(h[2]) == 0, "the one that shared is not");
        require(draw.outFrom(h[2]) == 102, "the holder whose share was kept is out for good");
    }

    function test_shares_that_add_up_to_nothing_are_no_key() public {
        four(1);
        address[] memory m = makersOf(S[1]);
        // the fourth share is the negation of the sum of the other three
        uint256 sum;
        for (uint256 j; j < 3; ++j) {
            sum = addmod(sum, scalar(S[1], j), N);
            shareAs(S[1], j);
        }
        bytes memory c = checkedBy(S[1], 3, N - sum, m[3]);
        bytes32 proofHash = proofHashOf(S[1], 3);
        vm.prank(m[3]);
        gate.shareChecked(S[1], c, proofHash, "");
        vouchAll(S[1]);
        require(draw.complete(S[1]), "complete");
        vm.expectRevert(Secp256k1.BadPoint.selector);
        gate.list(S[1], bytes32(vm.createWallet(7).publicKeyX));
        require(stateOf(S[1]) == TaxisSeatDraw.State.Drawn, "not listed");
        // complete and never to be listed: after twice the vouches' time anyone drops it, and the deposit goes back
        (,, uint256 at,,) = draw.lockOf(S[1]);
        toBlock(at + 2 * LIST_BLOCKS);
        vm.expectRevert(TaxisSeatDraw.TooSoon.selector);
        draw.drop(S[1]);
        advance(1);
        draw.drop(S[1]);
        require(stateOf(S[1]) == TaxisSeatDraw.State.Dead && tac.balanceOf(ALICE) == DEPOSIT, "the deposit is not stranded");
    }

    /// A share shown to be kept taints every lock its holder is a member of: one still drawn is not listed and is
    /// dropped at once, one already listed takes no reservation, and that holder is paid nothing more.
    function test_a_kept_share_taints_its_holders_other_locks() public {
        crew(3, 6);
        askAs(ALICE, 1);
        askAs(ALICE, 2);
        askAs(ALICE, 3);
        nextEpoch();
        keepAs(RAND);
        drawNext();
        drawNext();
        drawNext();
        // three locks of the same four: the first is listed, the second complete, and a share of the third is kept
        bytes32 key1 = listed(S[1]);
        shareAll(S[2]);
        vouchAll(S[2]);
        shareAll(S[3]);
        require(!draw.tainted(S[1]) && !draw.tainted(S[2]) && !draw.tainted(S[3]), "nothing is tainted yet");
        address out = holdersOf(S[3])[2];
        exposeAs(BOB, S[3], 2);
        require(has(holdersOf(S[1]), out) && has(holdersOf(S[2]), out), "its holder is a member of the other two");
        require(draw.tainted(S[1]) && draw.tainted(S[2]) && draw.tainted(S[3]), "every lock that holder is in");
        require(!draw.seedOut(S[1]) && !draw.seedOut(S[2]) && draw.seedOut(S[3]), "one share was shown to be kept");

        // the complete one is not listed; each is dropped after its wait, and the deposits go back
        bytes32 key2 = outputKey(S[2]);
        vm.expectRevert(TaxisSeatDraw.SeedOut.selector);
        gate.list(S[2], key2);
        (,, uint256 drawnAt,,) = draw.lockOf(S[2]);
        toBlock(drawnAt + 2 * LIST_BLOCKS + 1);
        draw.drop(S[2]);
        address[] memory h = holdersOf(S[1]);
        for (uint256 j = 1; j < 4; ++j) {
            require(draw.benchFrom(h[j]) == 0, "nobody is benched for a complete lock");
        }
        draw.drop(S[3]);
        require(stateOf(S[2]) == TaxisSeatDraw.State.Dead && tac.balanceOf(ALICE) == 2 * DEPOSIT, "both deposits are back");

        // the listed one takes no reservation, from the account it was asked for either
        uint256 fee = gate.fee();
        vm.expectRevert(TaxisSeatGate.Tainted.selector);
        vm.prank(ALICE);
        gate.reserve(key1, ALICE, 0, address(tac), fee);
        (address to,,) = gate.reservationOf(key1);
        require(to == address(0), "not reserved");

        // and its deposit goes back to the asker: no member is paid for it
        draw.settle(S[1]);
        require(tac.balanceOf(ALICE) == 3 * DEPOSIT && tac.balanceOf(address(draw)) == 0, "all back");
        for (uint256 j; j < 4; ++j) {
            vm.expectRevert(h[j] == out ? TaxisSeatDraw.IsOut.selector : TaxisSeatDraw.Nothing.selector);
            draw.claim(S[1], j);
        }
    }

    function test_a_holder_that_is_out_shares_into_no_lock() public {
        crew(3, 6);
        askAs(ALICE, 1);
        askAs(ALICE, 2);
        nextEpoch();
        keepAs(RAND);
        drawNext();
        drawNext();
        shareAll(S[1]);
        address[] memory h = holdersOf(S[1]);
        // the share in slot 2 of the first lock is shown to be kept: its maker shares into no other lock
        exposeAs(BOB, S[1], 2);
        address[] memory m2 = makersOf(S[2]);
        address[] memory h2 = holdersOf(S[2]);
        uint256 slot;
        for (uint256 j = 1; j < h2.length; ++j) {
            if (h2[j] == h[2]) slot = j;
        }
        require(slot != 0, "the same holder is in the second lock");
        bytes memory c = checkedBy(S[2], slot, scalar(S[2], slot), m2[slot]);
        bytes32 proofHash = proofHashOf(S[2], slot);
        vm.expectRevert(TaxisWeGate.Exposed.selector);
        vm.prank(m2[slot]);
        gate.shareChecked(S[2], c, proofHash, "");
    }

    function test_the_draw_refuses_a_share_from_a_holder_that_is_out() public {
        crew(3, 6);
        askAs(ALICE, 1);
        nextEpoch();
        // epoch 101: holder 1 names another maker, which counts from 102
        enlist(holder(1), address(0xB001));
        arm(address(0xB001), 2);
        askAs(ALICE, 2);
        keepAs(RAND);
        drawNext();
        shareAll(S[1]);
        nextEpoch();
        keepAs(RAND);
        drawNext();
        address[] memory h1 = holdersOf(S[1]);
        address[] memory h2 = holdersOf(S[2]);
        uint256 a;
        uint256 b;
        for (uint256 j = 1; j < 4; ++j) {
            if (h1[j] == holder(1)) a = j;
            if (h2[j] == holder(1)) b = j;
        }
        require(a != 0 && b != 0 && makersOf(S[1])[a] == makerFor(1) && makersOf(S[2])[b] == address(0xB001), "two makers");
        // the old maker's share of the first lock is shown to be kept: the holder is out, whatever maker it has now
        exposeAs(BOB, S[1], a);
        require(draw.outFrom(holder(1)) == 103 && !gate.exposed(address(0xB001)), "the holder, not only that maker");
        bytes memory c = checkedBy(S[2], b, scalar(S[2], b), address(0xB001));
        bytes32 proofHash = proofHashOf(S[2], b);
        vm.expectRevert(TaxisSeatDraw.IsOut.selector);
        vm.prank(address(0xB001));
        gate.shareChecked(S[2], c, proofHash, "");
    }

    function test_a_kept_share_closes_a_listed_lock_nobody_reserved() public {
        four(1);
        bytes32 key = listed(S[1]);
        exposeAs(BOB, S[1], 1);
        (address to,,) = gate.reservationOf(key);
        require(to == BURN, "closed to payments");
        vm.expectRevert(TaxisWeGate.AlreadyReserved.selector);
        gate.reserve(key, ALICE, 0, address(tac), type(uint256).max);
        // a slot with no share shows nothing
        vm.expectRevert(TaxisWeGate.Incomplete.selector);
        gate.expose(S[1], 9, new bytes(64));
    }

    /// A gate that names no art contract has no pictures: the two views return an empty string, and nothing else changes.
    function test_a_gate_with_no_art_contract_has_empty_pictures() public {
        if (artAt != address(0)) return;
        four(1);
        TaxisLock nft = gate.lock();
        uint256 id = fill(ALICE, listed(S[1]));
        require(gate.art() == address(0), "no art contract");
        require(bytes(nft.tokenURI(id)).length == 0 && bytes(gate.vault().uri(nft.record(id).classId)).length == 0, "empty");
    }

    // ── who a lock is for ──

    function test_a_lock_is_reserved_only_for_the_account_it_was_asked_for() public {
        four(1);
        bytes32 key = listed(S[1]);
        // not for another account, whoever pays
        vm.expectRevert(TaxisSeatGate.NotAsker.selector);
        gate.reserve(key, BOB, 0, address(tac), type(uint256).max);
        tac.give(BOB, MIN_FEE);
        vm.prank(BOB);
        tac.approve(address(gate), type(uint256).max);
        vm.expectRevert(TaxisSeatGate.NotAsker.selector);
        vm.prank(BOB);
        gate.reserve(key, BOB, 0, address(tac), type(uint256).max);
        // nor by another for the asker, with a reference or without: a reservation is made once, so it is the asker's
        vm.expectRevert(TaxisSeatGate.NotAsker.selector);
        vm.prank(BOB);
        gate.reserve(key, ALICE, bytes32(uint256(7)), address(tac), type(uint256).max);
        vm.expectRevert(TaxisSeatGate.NotAsker.selector);
        vm.prank(BOB);
        gate.reserve(key, ALICE, 0, address(tac), type(uint256).max);
        (address none,,) = gate.reservationOf(key);
        require(none == address(0) && tac.balanceOf(BOB) == MIN_FEE, "nothing reserved, nothing paid");
        tac.give(ALICE, MIN_FEE);
        vm.prank(ALICE);
        tac.approve(address(gate), type(uint256).max);
        vm.prank(ALICE);
        gate.reserve(key, ALICE, bytes32(uint256(7)), address(tac), type(uint256).max);
        (address to,, bytes32 ref) = gate.reservationOf(key);
        require(to == ALICE && ref == bytes32(uint256(7)) && tac.balanceOf(BOB) == MIN_FEE, "reserved by the asker, with its own reference");
    }

    /// A lock of the smaller size is the asker's own choice: what another reserves for the asker is a lock of the
    /// largest, and a payment of any other amount than the reserved one issues nothing.
    function test_only_the_asker_reserves_a_smaller_size() public {
        four(1);
        TaxisLock nft = gate.lock();
        bytes32 key = listed(S[1]);
        tac.give(BOB, 10 * MIN_FEE);
        vm.prank(BOB);
        tac.approve(address(gate), type(uint256).max);
        vm.expectRevert(TaxisSeatGate.NotAsker.selector);
        vm.prank(BOB);
        gate.reserve(key, ALICE, 0, SMALL, address(tac), type(uint256).max);
        tac.give(ALICE, 2 * MIN_FEE);
        vm.prank(ALICE);
        tac.approve(address(gate), type(uint256).max);
        vm.prank(ALICE);
        gate.reserve(key, ALICE, 0, SMALL, address(tac), type(uint256).max);
        (address to, uint64 sats, bytes32 ref) = gate.reservationOf(key);
        require(to == ALICE && sats == SMALL && ref == 0, "the asker reserved its lock for the smaller size");
        payFor(ALICE, key, SIZE, TaxisWeGate.WrongAmount.selector);
        uint256 id = payFor(ALICE, key, SMALL, 0);
        require(id != 0 && nft.ownerOf(id) == ALICE && nft.record(id).sats == SMALL, "a lock of the smaller size, the asker's");

        // seat review 3: a smaller payment by somebody else to a lock reserved for the largest issues nothing, so the
        // asker's lock is of what the asker pays
        require(drawn(2, RAND), "a second lock");
        bytes32 other = listed(S[2]);
        vm.expectRevert(TaxisSeatGate.NotAsker.selector);
        vm.prank(BOB);
        gate.reserve(other, ALICE, 0, address(tac), type(uint256).max);
        asAsker(ALICE);
        gate.reserve(other, ALICE, 0, address(tac), type(uint256).max);
        (, sats,) = gate.reservationOf(other);
        require(sats == SIZE, "reserved by its asker for the largest");
        payFor(ALICE, other, SMALL, TaxisWeGate.WrongAmount.selector);
        id = payFor(ALICE, other, SIZE, 0);
        require(nft.record(id).sats == SIZE, "the lock issues for the reserved size");
    }

    function test_the_asker_names_its_own_reference() public {
        four(1);
        bytes32 key = listed(S[1]);
        tac.give(ALICE, MIN_FEE);
        vm.prank(ALICE);
        tac.approve(address(gate), type(uint256).max);
        vm.prank(ALICE);
        gate.reserve(key, ALICE, bytes32(uint256(7)), address(tac), type(uint256).max);
        (address to,, bytes32 ref) = gate.reservationOf(key);
        require(to == ALICE && ref == bytes32(uint256(7)), "reserved with the asker's own reference");
    }

    // ── from the asking to the redeeming ──

    function test_a_lock_goes_from_the_asking_to_its_redeeming() public {
        four(1);
        bytes32 key = listed(S[1]);
        uint256 id = fill(ALICE, key);
        TaxisLock nft = gate.lock();
        require(id != 0 && nft.ownerOf(id) == ALICE, "the payment issued the lock's NFT to the account it named");
        require(nft.record(id).seed == S[1] && nft.record(id).classId == gate.CLASS(), "of the gate's class, for the seed");

        bytes32 redeemKey = keccak256("the redeemer's key");
        vm.prank(ALICE);
        gate.redeemCommit(id, type(uint64).max, redeemKey);
        require(gate.redeemKeyOf(S[1]) == redeemKey, "the key the lock is opened for");

        // opening a redeemed lock decrypts its shares: one of them shows nothing about its maker
        bytes32 m = sha256(abi.encodePacked("tacit-taxis/exposed/v1", block.chainid, address(gate), S[1], uint8(1), BOB));
        bytes memory proof = sign(scalar(S[1], 1), m);
        vm.expectRevert(TaxisWeGate.AlreadyRedeemed.selector);
        vm.prank(BOB);
        gate.expose(S[1], 1, proof);
    }

    function test_the_gate_fits_the_code_size_limit() public view {
        require(address(gate).code.length <= 24_576 && address(draw).code.length <= 24_576, "EIP-170");
    }
}
