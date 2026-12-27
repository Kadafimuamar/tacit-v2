// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {AnyBlock} from "./TaxisWeGate.t.sol";
import {LiveSeats} from "./LiveSeats.sol";
import {SeatFixture, ILiveSeats} from "./SeatFixture.sol";
import {TaxisSeatDraw, ISeats, ISeatToken, SeatTerms} from "../src/TaxisSeatDraw.sol";
import {TaxisSeatGate} from "../src/TaxisSeatGate.sol";
import {TaxisLocks} from "../src/TaxisLocks.sol";
import {FeeTerms} from "../src/FeeTerms.sol";

interface ForkVm {
    function getBlockNumber() external view returns (uint256);
}

interface IErc20 {
    function balanceOf(address) external view returns (uint256);
    function transfer(address, uint256) external returns (bool);
    function approve(address, uint256) external returns (bool);
}

/// The seat draw and its gate deployed on a fork of Ethereum mainnet, over the Starfish seats contract and TAC as they
/// are there: the house and the seats' holders name makers, a lock is asked for, drawn, shared into, vouched for and
/// listed, and its deposit is paid out in TAC. It runs only with MAINNET_RPC_URL set, and does nothing otherwise.
/// The Bitcoin header relay is a stand-in, and so is the randomness's block (its hash is set here): the fork is of the
/// seats and the token, which is what the draw reads and moves.
contract TaxisSeatForkTest is SeatFixture {
    address constant LIVE = 0x000000000001c30175A9c8d3f72CD1b756FcD312;
    IErc20 constant TAC = IErc20(LiveSeats.TAC);
    uint256 constant STAKE = 20e18;

    /// nothing here: the test makes its own fork, or does nothing
    function setUp() public override {}

    /// one seat drawn beside the house's maker is enough, as the seats stand
    function shape() internal pure override returns (uint256 most, uint256 least) {
        return (3, 1);
    }

    function askLive(address who) internal returns (uint256 e, uint256 index) {
        // TAC for the deposit, out of the seats contract's own balance: in this fork alone
        vm.prank(LIVE);
        TAC.transfer(who, STAKE);
        vm.prank(who);
        TAC.approve(address(draw), STAKE);
        vm.prank(who);
        return draw.ask(who);
    }

    function test_a_lock_is_made_over_the_live_seats() public {
        string memory url = vm.envOr("MAINNET_RPC_URL", string(""));
        // without a node this test checks nothing, and says so
        if (bytes(url).length == 0) {
            vm.skip(true);
            return;
        }
        vm.createSelectFork(url);
        blk = ForkVm(address(vm)).getBlockNumber();
        require(block.chainid == 1, "a fork of mainnet");
        require(LIVE.codehash == keccak256(LiveSeats.CODE), "the code the other tests run on is the live contract's");
        seats = ILiveSeats(LIVE);
        address house = seats.house();
        // a holder of a seat that is not the house: the one the draw can pick
        address other;
        uint256 n = seats.seats();
        for (uint256 i; i < n; ++i) {
            address who = seats.seatAt(i, false);
            if (who != house) other = who;
        }
        require(other != address(0), "the live seats have a holder beside the house");

        // deployed with numbers mainnet's floors take
        relay = new AnyBlock();
        SeatTerms memory t = seatTerms();
        t.deposit = STAKE;
        address gateAt = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 2);
        locks = new TaxisLocks(relay, 6, 300, gateAt);
        draw = new TaxisSeatDraw(ISeats(LIVE), gateAt, ISeatToken(address(TAC)), t);
        gate = new TaxisSeatGate(
            GENESIS, locks, draw, sizeList(), placeholders(draw), GATEKEY, words(), PER_DAY, 1 hours, 12,
            FeeTerms(address(TAC), MIN_FEE, DOUBLING, STEP), kind2(), address(0), address(0)
        );
        require(address(gate) == gateAt && draw.SPAN() == 800 && draw.epoch() == seats.epoch(), "deployed over the live seats");

        // the house and the other holder name their makers, which register commitments
        vm.prank(HOUSE_MAKER);
        draw.serve(house);
        vm.prank(house);
        draw.enlist(HOUSE_MAKER);
        vm.prank(makerFor(1));
        draw.serve(other);
        vm.prank(other);
        draw.enlist(makerFor(1));
        arm(HOUSE_MAKER, 2);
        arm(makerFor(1), 2);

        uint256 seatsHeld = TAC.balanceOf(LIVE);
        askLive(ALICE);
        (uint256 askedIn, uint256 second) = askLive(BOB);
        require(TAC.balanceOf(address(draw)) == 2 * STAKE && draw.houseOf(epochNow()) == house, "asked for, in TAC");

        nextEpoch();
        keepAs(RAND);
        (bytes32 seed, bool ok) = draw.draw();
        require(ok && seed == seedAt(askedIn, 0, RAND) && draw.askerOf(seed) == ALICE, "drawn, with the seed the draw makes");
        (address[] memory m, address[] memory h,) = draw.membersOf(seed);
        require(m.length == 2 && m[0] == HOUSE_MAKER && h[0] == house, "the house's maker");
        require(m[1] == makerFor(1) && h[1] == other, "and the other holder's");

        // shares, vouches, the listing
        bytes32 key = listed(seed);
        (,, address reserver,,) = locks.locks(key);
        require(gate.outputKeyOf(seed) == key && reserver == address(gate), "listed");

        // the deposit, in TAC, to the two seats' holders
        uint256 hadHouse = TAC.balanceOf(house);
        uint256 hadOther = TAC.balanceOf(other);
        advance(LIST_BLOCKS + 1);
        draw.settle(seed);
        draw.claim(seed, 0);
        draw.claim(seed, 1);
        require(TAC.balanceOf(house) == hadHouse + STAKE / 2 && TAC.balanceOf(other) == hadOther + STAKE / 2, "paid in TAC");

        // the second lock is left undrawn: it lapses with the epoch, and its deposit goes back
        nextEpoch();
        draw.reclaim(askedIn, second);
        require(TAC.balanceOf(BOB) == STAKE && TAC.balanceOf(address(draw)) == 0, "the draw holds nothing it does not owe");
        require(TAC.balanceOf(LIVE) == seatsHeld - 2 * STAKE, "the seats' TAC moved only as this test moved it");
    }
}
