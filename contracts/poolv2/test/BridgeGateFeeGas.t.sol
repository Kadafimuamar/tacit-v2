// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";
import {BridgeGate} from "../src/BridgeGate.sol";
import {GateAncestry} from "../src/GateAncestry.sol";
import {HasherStack} from "./HasherStack.sol";
import {FlagVerifier, MockToken} from "./PoolV2Mocks.sol";
import {MockSP1, MockGateRelay} from "./BridgeGateMocks.sol";
import {ERC20} from "solady/tokens/ERC20.sol";

interface IFeeHook {
    function tokensReceived(address from, uint256 amount) external;
}

/// An ERC-20 that calls `tokensReceived` on a recipient that asked for it (ERC-777 style). It also records the gas `transfer`
/// was entered with when `watched` is the caller, so a test can read how much gas the gate gave it.
contract FeeHookToken is ERC20 {
    mapping(address => bool) public hooked;
    address public watched;
    uint256 public gasSeen;

    function name() public pure override returns (string memory) {
        return "Hook";
    }

    function symbol() public pure override returns (string memory) {
        return "HK";
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function setHooked(address a, bool h) external {
        hooked[a] = h;
    }

    function watch(address a) external {
        watched = a;
    }

    function transfer(address to, uint256 amount) public override returns (bool) {
        uint256 g = gasleft();
        if (msg.sender == watched) gasSeen = g;
        return super.transfer(to, amount);
    }

    function _afterTokenTransfer(address from, address to, uint256 amount) internal override {
        if (hooked[to]) IFeeHook(to).tokensReceived(from, amount);
    }
}

/// A fee recipient whose receive hook does `WORK` gas of work.
contract FeeHookWorker {
    uint256 public immutable WORK;

    constructor(uint256 work) {
        WORK = work;
    }

    function tokensReceived(address, uint256) external view {
        uint256 start = gasleft();
        uint256 x;
        while (start - gasleft() < WORK) {
            x = uint256(keccak256(abi.encode(x)));
        }
    }
}

/// The fee of a mint goes to the recipient its burn names, and whoever submits the mint cannot change that with the gas
/// limit. The gate gives the token exactly FEE_GAS for that transfer and refuses (`LowGas`) to make it with less in hand,
/// so the transfer does the same at every gas limit: a recipient the token can pay within FEE_GAS is always paid, and one
/// it cannot is never paid (the fee then goes to the submitter, at every gas limit that lands).
///
/// Before that rule the transfer got whatever gas was left, and a failure of it for any reason sent the fee to the
/// submitter: a submitter chose a gas limit at which the mint finished and the recipient's receive hook ran out of gas.
/// Every test here but the first fails on that code.
contract BridgeGateFeeGasTest is Test {
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    uint256 constant PLAIN = 5;
    uint256 constant HOOK = 6;
    uint256 constant UNIT = 1e10;
    uint256 constant CONF = 6;
    /// The gate's ANCHOR_DWELL.
    uint256 constant DWELL = 100;
    /// The gate's FEE_GAS (internal there): the gas a token gets to pay a fee to the recipient its burn names.
    uint256 constant FEE_GAS = 500_000;
    uint64 constant UNITS_OUT = 1e8;
    uint64 constant FEE_UNITS = 5e6;
    uint256 constant FEE = uint256(FEE_UNITS) * UNIT;
    /// By signature, so that this file also builds against a gate without the error (and fails there, as it should).
    bytes4 constant LOW_GAS = bytes4(keccak256("LowGas()"));
    bytes32 constant BURN_ROOT = keccak256("burn-root");
    bytes32 constant POOL_ROOT = keccak256("pool-root");
    bytes32 constant DEST = keccak256("bitcoin-note-leaf");

    /// What one `bridgeMint` did at one gas limit.
    enum Outcome {
        Paid, // landed, the burn's recipient holds the fee
        Redirected, // landed, the submitter holds the fee
        LowGas, // reverted LowGas()
        Reverted // reverted any other way (out of gas included)
    }

    struct Tally {
        uint256 paid;
        uint256 redirected;
        uint256 lowGas;
        uint256 reverted;
    }

    ShieldedPoolV2 pool;
    MockGateRelay relay;
    BridgeGate gate;
    MockToken plain;
    FeeHookToken hook;
    bytes32 plainId;
    bytes32 hookId;
    address alice = makeAddr("alice");

    function setUp() public {
        vm.warp(1_750_000_000);
        vm.roll(24_000_000);
        plain = new MockToken();
        hook = new FeeHookToken();
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](3);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        cfg[1] = ShieldedPoolV2.AssetConfig(PLAIN, address(plain), UNIT);
        cfg[2] = ShieldedPoolV2.AssetConfig(HOOK, address(hook), UNIT);
        pool = new ShieldedPoolV2(
            IPoolV2Verifier(address(new FlagVerifier())), IPoolV2Hasher(address(HasherStack.make())), cfg
        );
        relay = new MockGateRelay(40);
        gate = new BridgeGate(
            pool,
            new MockSP1(),
            keccak256("relay-vkey"),
            keccak256("mint-vkey"),
            relay,
            CONF,
            relay.at(10),
            keccak256("genesis"),
            new GateAncestry()
        );
        plainId = gate.bridgeIdFor(address(plain));
        hookId = gate.bridgeIdFor(address(hook));
        // The relay's matured anchor (block 33) settles, and the first attestation opens the lane.
        gate.noteAnchor();
        vm.roll(block.number + DWELL);
        gate.noteAnchor();
        _attest(keccak256("genesis"), keccak256("opened"), relay.at(10), relay.at(12), 0, 0);
        // Both tokens cross out, and an attestation takes the two cross-outs in: their escrow is what the mints below pay from.
        plain.mint(alice, 100 ether);
        hook.mint(alice, 100 ether);
        vm.startPrank(alice);
        plain.approve(address(pool), type(uint256).max);
        hook.approve(address(pool), type(uint256).max);
        pool.shield(PLAIN, 5e8, 43, "");
        pool.shield(HOOK, 5e8, 44, "");
        gate.crossOut(_spend(PLAIN, 12, 3e8));
        gate.crossOut(_spend(HOOK, 13, 3e8));
        vm.stopPrank();
        uint64 crossedAt = uint64(block.timestamp);
        skip(15 minutes);
        _attest(keccak256("opened"), keccak256("attested"), relay.at(12), relay.at(33), 2, crossedAt);
        // The submitter (this contract) already holds both tokens: a fee that came to it would cost the least gas, which is
        // the case that made the old redirect easiest.
        plain.mint(address(this), 1 ether);
        hook.mint(address(this), 1 ether);
    }

    // ───────── helpers ─────────

    function _attest(bytes32 prior, bytes32 next, bytes32 prev, bytes32 tip, uint64 count, uint64 cutoff) internal {
        BridgeGate.ReflectionPV memory r;
        r.chainBinding = gate.CHAIN_BINDING();
        r.priorDigest = prior;
        r.newDigest = next;
        r.bitcoinPrevHash = prev;
        r.bitcoinTipHash = tip;
        r.bitcoinHeight = uint64(relay.blockHeight(tip));
        r.bitcoinPoolRoot = POOL_ROOT;
        r.bitcoinBurnRoot = BURN_ROOT;
        r.crossOutCount = count;
        r.crossOutHash = gate.crossOutHashAt(count);
        r.crossOutCutoff = cutoff;
        gate.attestReflection(abi.encode(r), "");
    }

    function _spend(uint256 asset, uint256 nf, uint64 units) internal view returns (ShieldedPoolV2.Transaction memory t) {
        t.root = pool.root();
        t.asset = asset;
        t.nf = [nf, uint256(0)];
        t.recipient = address(gate);
        t.caller = address(gate);
        t.exit = units;
        t.exitData = abi.encode(DEST);
    }

    /// The call data of a mint of one burn of `bridgeId` whose fee the burn committed to `feeTo`.
    function _mintData(bytes32 bridgeId, bytes32 burnId, uint256 inner, address feeTo) internal view returns (bytes memory) {
        BridgeGate.Mint[] memory ms = new BridgeGate.Mint[](1);
        ms[0] = BridgeGate.Mint(bridgeId, burnId, UNITS_OUT, FEE_UNITS, inner, keccak256(""), feeTo);
        bytes memory pv = abi.encode(BridgeGate.MintPV(1, gate.CHAIN_BINDING(), BURN_ROOT, POOL_ROOT, ms));
        return abi.encodeCall(gate.bridgeMint, (pv, "", new bytes[](1)));
    }

    /// Submits the mint with exactly `gasLimit` gas, says what happened, and puts the state back. A mint that lands paid the
    /// note and the fee, and the whole fee went to exactly one of the recipient and the submitter.
    function _try(bytes memory data, ERC20 tok, address payee, uint256 gasLimit) internal returns (Outcome o) {
        (o,) = _tryAndSee(data, tok, payee, gasLimit);
    }

    /// `_try`, and the gas the hook token's `transfer` saw when the gate called it (read before the state is put back).
    function _tryAndSee(bytes memory data, ERC20 tok, address payee, uint256 gasLimit) internal returns (Outcome o, uint256 seen) {
        uint256 snap = vm.snapshotState();
        uint256 mine = tok.balanceOf(address(this));
        uint256 held = tok.balanceOf(address(gate));
        (bool ok, bytes memory ret) = address(gate).call{gas: gasLimit}(data);
        if (!ok) {
            o = ret.length == 4 && bytes4(ret) == LOW_GAS ? Outcome.LowGas : Outcome.Reverted;
        } else {
            assertEq(held - tok.balanceOf(address(gate)), (uint256(UNITS_OUT) + FEE_UNITS) * UNIT, "the gate paid out another sum");
            uint256 toPayee = tok.balanceOf(payee);
            uint256 toMe = tok.balanceOf(address(this)) - mine;
            assertEq(toPayee + toMe, FEE, "the fee went nowhere");
            assertTrue(toPayee == 0 || toMe == 0, "the fee was split");
            o = toMe == 0 ? Outcome.Paid : Outcome.Redirected;
        }
        seen = hook.gasSeen();
        vm.revertToStateAndDelete(snap);
    }

    function _scan(bytes memory data, ERC20 tok, address payee, uint256 from, uint256 to, uint256 step)
        internal
        returns (Tally memory t)
    {
        for (uint256 g = from; g <= to; g += step) {
            Outcome o = _try(data, tok, payee, g);
            if (o == Outcome.Paid) t.paid++;
            else if (o == Outcome.Redirected) t.redirected++;
            else if (o == Outcome.LowGas) t.lowGas++;
            else t.reverted++;
        }
    }

    function _lands(bytes memory data, ERC20 tok, address payee, uint256 gasLimit) internal returns (bool) {
        Outcome o = _try(data, tok, payee, gasLimit);
        return o == Outcome.Paid || o == Outcome.Redirected;
    }

    /// The least gas limit at which the mint lands (it lands at every limit above it).
    function _leastGasThatLands(bytes memory data, ERC20 tok, address payee) internal returns (uint256 hi) {
        uint256 lo = 300_000;
        hi = 4_000_000;
        assertFalse(_lands(data, tok, payee, lo), "the mint landed with 300,000 gas");
        assertTrue(_lands(data, tok, payee, hi), "the mint did not land with 4,000,000 gas");
        while (hi - lo > 1) {
            uint256 mid = (lo + hi) / 2;
            if (_lands(data, tok, payee, mid)) hi = mid;
            else lo = mid;
        }
    }

    // ───────── the tests ─────────

    /// A plain token: at no gas limit does the mint land with the fee at the submitter.
    function test_aPlainTokensFeeIsNeverRedirectedByTheGasLimit() public {
        address payee = makeAddr("fee recipient");
        bytes memory data = _mintData(plainId, keccak256("burn 1"), 801, payee);
        Tally memory t = _scan(data, plain, payee, 400_000, 1_400_000, 8_000);
        assertGt(t.paid, 0, "no gas limit landed");
        assertEq(t.redirected, 0, "a plain token's fee went to the submitter");
    }

    /// A recipient whose receive hook fits in FEE_GAS: at every gas limit the recipient is paid or the mint reverts. The
    /// submitter never gets the fee. (The hook gets what the token leaves of FEE_GAS: about 465,000 here.)
    function test_aHookCheaperThanFeeGasIsPaidOrTheMintReverts() public {
        uint256[4] memory work = [uint256(60_000), 150_000, 300_000, 420_000];
        for (uint256 i; i < work.length; ++i) {
            FeeHookWorker w = new FeeHookWorker(work[i]);
            hook.setHooked(address(w), true);
            bytes memory data = _mintData(hookId, keccak256(abi.encode("burn 2", i)), 810 + i, address(w));
            Tally memory t = _scan(data, hook, address(w), 500_000, 1_300_000 + work[i], 10_000);
            assertGt(t.paid, 0, "no gas limit landed");
            assertEq(t.redirected, 0, "the submitter took the fee of a recipient the token can pay within FEE_GAS");
        }
    }

    /// A recipient whose receive hook does not fit in FEE_GAS: every gas limit that lands sends the fee to the submitter,
    /// a small one and a large one alike, and says so (`FeeRedirected`). The outcome is the token's, not the gas limit's.
    function test_aHookDearerThanFeeGasRedirectsAtEveryGasLimitThatLands() public {
        uint256[2] memory work = [uint256(600_000), 1_500_000];
        for (uint256 i; i < work.length; ++i) {
            FeeHookWorker w = new FeeHookWorker(work[i]);
            hook.setHooked(address(w), true);
            bytes32 burnId = keccak256(abi.encode("burn 3", i));
            bytes memory data = _mintData(hookId, burnId, 820 + i, address(w));
            Tally memory t = _scan(data, hook, address(w), 500_000, 2_500_000, 25_000);
            assertGt(t.redirected, 0, "no gas limit landed");
            assertEq(t.paid, 0, "a gas limit paid a recipient that FEE_GAS cannot pay");
            assertEq(
                uint8(_try(data, hook, address(w), 12_000_000)), uint8(Outcome.Redirected), "a large gas limit paid the recipient"
            );
            vm.expectEmit(address(gate));
            emit BridgeGate.FeeRedirected(burnId, address(w), address(this), address(hook), FEE);
            (bool ok,) = address(gate).call{gas: 3_000_000}(data);
            assertTrue(ok);
        }
    }

    /// A mint that reaches a token fee without the gas to give the transfer its whole FEE_GAS reverts `LowGas`: it does
    /// not land with the fee somewhere else. One gas below the least limit that lands is already refused that way.
    function test_aStarvedTokenFeeRevertsLowGas() public {
        address payee = makeAddr("fee recipient");
        bytes memory data = _mintData(plainId, keccak256("burn 4"), 840, payee);
        uint256 least = _leastGasThatLands(data, plain, payee);
        assertEq(uint8(_try(data, plain, payee, least)), uint8(Outcome.Paid), "the least gas that lands did not pay the recipient");
        assertEq(uint8(_try(data, plain, payee, least - 1)), uint8(Outcome.LowGas), "one gas less did not revert LowGas");
        assertEq(uint8(_try(data, plain, payee, least - 100_000)), uint8(Outcome.LowGas), "100,000 gas less did not revert LowGas");

        // The same with a hooked recipient, at gas limits that would leave its hook less than it needs.
        FeeHookWorker w = new FeeHookWorker(300_000);
        hook.setHooked(address(w), true);
        data = _mintData(hookId, keccak256("burn 4 hook"), 841, address(w));
        least = _leastGasThatLands(data, hook, address(w));
        assertEq(uint8(_try(data, hook, address(w), least)), uint8(Outcome.Paid), "the least gas that lands did not pay the hooked recipient");
        assertEq(uint8(_try(data, hook, address(w), least - 1)), uint8(Outcome.LowGas), "one gas less did not revert LowGas (hook)");
        assertEq(uint8(_try(data, hook, address(w), least - 250_000)), uint8(Outcome.LowGas), "250,000 gas less did not revert LowGas (hook)");
    }

    /// The token is entered with exactly FEE_GAS at the least gas limit that lands and at any larger one.
    function test_theTokenGetsExactlyFeeGasWhateverTheGasLimit() public {
        // What `transfer` sees of FEE_GAS when it is called with exactly that much.
        hook.watch(address(this));
        (bool ok,) = address(hook).call{gas: FEE_GAS}(abi.encodeCall(hook.transfer, (makeAddr("anyone"), 1)));
        assertTrue(ok);
        uint256 want = hook.gasSeen();
        assertGt(want, FEE_GAS - 1_000); // only the token's own entry lies between
        assertLt(want, FEE_GAS);

        hook.watch(address(gate));
        address payee = makeAddr("fee recipient");
        bytes memory data = _mintData(hookId, keccak256("burn 5"), 850, payee);
        uint256 least = _leastGasThatLands(data, hook, payee);
        uint256[4] memory limits = [least, least + 137_000, 3_000_000, 12_000_000];
        for (uint256 i; i < limits.length; ++i) {
            (Outcome o, uint256 seen) = _tryAndSee(data, hook, payee, limits[i]);
            assertEq(uint8(o), uint8(Outcome.Paid), "the mint did not pay the recipient");
            assertEq(seen, want, "the token was not entered with exactly FEE_GAS");
        }
    }
}
