// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {LibClone} from "solady/utils/LibClone.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {ShieldedPoolV2} from "./ShieldedPoolV2.sol";
import {tokenBalance} from "./TokenBalance.sol";

/// @title ShieldBox
/// @notice The code behind every box: a box holds what was paid to it until its factory moves it, and does nothing
///         else. Boxes are minimal proxies of one ShieldBox that ShieldBoxes deploys (Solady's LibClone layout behind
///         a check for a plain payment: ShieldBoxes.BOX_HEAD), so `factory` is that ShieldBoxes for every box.
contract ShieldBox {
    using SafeTransferLib for address;

    /// The ShieldBoxes that deployed this implementation: the only caller of `move`. A box reads it from the
    /// implementation's code, so it is the same for every box.
    address public immutable factory = msg.sender;

    /// `move` called by an address other than the factory.
    error NotFactory();

    /// Not reachable through a box: a call without calldata stops in BOX_HEAD before the proxy delegates. ETH sent to
    /// the implementation's own address stays there.
    receive() external payable {}

    /// Sends `amount` of `token` (address(0) = ETH) from the box to `to`; only the factory may call it. ETH is
    /// force-sent: `to` cannot refuse it, and its code runs with at most 100,000 gas.
    function move(address token, address to, uint256 amount) external {
        if (msg.sender != factory) revert NotFactory();
        if (token == address(0)) to.forceSafeTransferETH(amount);
        else token.safeTransfer(to, amount);
    }
}

/// @title ShieldBoxes
/// @notice Counterfactual deposit addresses for ShieldedPoolV2 (no owner). An intent names an asset, the note's inner,
///         a memo hash, a refund address, a deadline and a tip; its box address follows from it (`boxOf`) before any
///         code is there, so anything that can pay an address can pay into a note: an exchange, a bridge, or a public
///         withdrawal from another pool. The intent reaches the chain only in the calldata of `complete` or `refund`;
///         a call of either that succeeds leaves the box deployed.
///
///         `complete` (anyone, any number of times, at any time: it has no deadline) shields the box's balance less the
///         tip, in whole units of the asset, into a note h3(LEAF; asset, units, inner) with the intent's memo, and pays
///         the tip to the caller: the intent's `tip`, or a tenth of the box's balance if that is less, so no single
///         completion takes more than a tenth of what the box holds. A note holds at most 2^64 - 1 units. The remainder
///         below one unit, and anything above that bound, stays in the box for the next completion or the refund. A
///         failed `complete` (a wrong memo, say) reverts and the funds stay.
///
///         `refund` sends all of one token (or ETH) in the box to the refund address: the refund address may call it
///         at any time, anyone else only after the deadline (the funds still go to the refund address). Tokens paid by
///         mistake leave the same way. An intent whose refund address is zero, this factory or the pool has no refund; wallets
///         should not derive a box for one, nor for an intent `complete` cannot make a note of (an unlisted asset, an `inner`
///         that is not a field element, a memo of another length than the pool takes): what is paid to such a box with no
///         refund address stays in it.
///
///         Every completion of one intent makes a note to the same inner, with the same memo; the units differ and
///         are public in the pool's Shielded event, so a memo for a box must not carry the value.
///
///         A box that is already deployed takes a plain payment (value, no calldata) in 15 gas, without running the
///         proxy, so a payer that forwards Solidity's 2300-gas stipend (`transfer`, `send`) can pay it any number of
///         times. A payer that sends a plain transfer with a 21,000 gas limit (an exchange's or a wallet's default)
///         leaves no gas for any code at all: it can pay a box only while the box has no code, that is before its
///         first `complete` or `refund`, so such a payer should be given a new intent's box each time.
contract ShieldBoxes {
    using SafeTransferLib for address;

    struct Intent {
        uint256 asset; // the pool's asset id (`pool.tokenOf(asset)` is the token, address(0) for ETH)
        uint256 inner; // the note's inner; the pool refuses one at or above R
        bytes32 memoHash; // keccak256 of the memo `complete` must carry (of empty bytes for none)
        address refund; // where `refund` sends the box's funds; zero, the factory or the pool means the box has no refund
        uint64 deadline; // unix seconds; after it anyone may refund
        uint256 tip; // most base units of the asset paid to whoever completes, per completion (see MAX_TIP_DIVISOR)
    }

    /// A completion's tip is at most the box's balance divided by this. The tip comes off the balance before the whole units are
    /// counted, so against what is shielded it is at most a ninth, plus a ninth of what is left below one unit (a box of 2.22 units
    /// with a tip of 0.222 shields 1 unit); when the box holds more than 2^64 - 1 units it is also at most the shielded part
    /// divided by this.
    uint256 public constant MAX_TIP_DIVISOR = 10;

    /// The pool every box shields into.
    ShieldedPoolV2 public immutable pool;
    /// The ShieldBox implementation every box delegates to.
    address public immutable boxCode;
    /// keccak256 of a box's init code (boxInitCode)
    bytes32 public immutable boxInitCodeHash;

    // A box's runtime (50 bytes): BOX_HEAD, then Solady's 44-byte minimal proxy (LibClone) with its one jump moved 6
    // bytes on (PUSH1 0x30 in PROXY_TAIL where Solady has 0x2a).
    //   BOX_HEAD: CALLDATASIZE PUSH1 5 JUMPI STOP JUMPDEST: no calldata stops (the value is kept), else on to the proxy
    // BOX_INIT is Solady's init code for a 50-byte runtime: PUSH1 0x32 RETURNDATASIZE DUP2 PUSH1 9 RETURNDATASIZE
    // CODECOPY RETURN (copies the runtime from offset 9 of the init code, where it starts, and returns it).
    bytes9 internal constant BOX_INIT = hex"60323d8160093d39f3";
    bytes6 internal constant BOX_HEAD = hex"36600557005b";
    bytes11 internal constant PROXY_HEAD = hex"3d3d3d3d363d3d37363d73";
    bytes13 internal constant PROXY_TAIL = hex"5af43d3d93803e603057fd5bf3";

    // Set while `complete` or `refund` runs; `receive` accepts ETH only then.
    bool transient _running;

    /// `index` is the leaf index of the new note, `units` its units, `tip` the base units paid to the caller.
    event Completed(address indexed box, uint256 indexed asset, uint256 index, uint64 units, uint256 tip);
    /// `amount` is what left the box: all of `token` it held, zero if none.
    event Refunded(address indexed box, address indexed token, address indexed refund, uint256 amount);

    error Busy(); // `complete` or `refund` is already running
    error BadMemo(); // keccak256(memo) is not the intent's memoHash
    error TooLittle(); // less than one unit is left after the tip
    error TooSoon(); // `refund` by an address other than the refund address, at or before the deadline
    error NotRunning(); // ETH sent here outside `complete` and `refund`
    error DeploymentFailed(); // CREATE2 did not produce the box address `boxOf` gives
    error BadRefund(); // the intent's refund address is zero, this contract or the pool

    /// Deploys the one ShieldBox implementation that every box delegates to; `pool_` is the pool boxes shield into.
    constructor(ShieldedPoolV2 pool_) {
        pool = pool_;
        address code = address(new ShieldBox());
        boxCode = code;
        boxInitCodeHash = keccak256(_initCode(code));
    }

    /// Accepts ETH only while `complete` or `refund` runs: `complete` takes the box's ETH through here before it
    /// shields it.
    receive() external payable {
        if (!_running) revert NotRunning();
    }

    /// The address of the intent's box, whether or not it has code yet.
    function boxOf(Intent calldata i) public view returns (address) {
        return LibClone.predictDeterministicAddress(boxInitCodeHash, _salt(i), address(this));
    }

    /// The init code every box is deployed with (CREATE2 from this contract, salt keccak256(abi.encode(intent))).
    function boxInitCode() external view returns (bytes memory) {
        return _initCode(boxCode);
    }

    function _initCode(address code) internal pure returns (bytes memory) {
        return abi.encodePacked(BOX_INIT, BOX_HEAD, PROXY_HEAD, code, PROXY_TAIL);
    }

    /// @notice Shields what the intent's box holds into the intent's note, pays the tip to the caller, and returns the
    ///         note's leaf index and units. Reverts BadMemo unless keccak256(memo) is the intent's memoHash, and
    ///         TooLittle if less than one unit is left after the tip; the pool refuses a memo that is neither empty nor
    ///         MEMO_BYTES long. There is no deadline: it works at any time, also once anyone may refund the box.
    function complete(Intent calldata i, bytes calldata memo) external returns (uint256 index, uint64 units) {
        if (_running) revert Busy();
        _running = true;
        if (keccak256(memo) != i.memoHash) revert BadMemo();
        address token = pool.tokenOf(i.asset); // reverts UnknownAsset
        uint256 unit = pool.unitOf(i.asset);
        ShieldBox box = _box(i);

        (uint256 n, uint256 tip) = _split(i, token, address(box), unit);
        if (n == 0) revert TooLittle();
        units = uint64(n);
        uint256 amount = n * unit;

        box.move(token, address(this), amount);
        if (tip != 0) box.move(token, msg.sender, tip);
        if (token == address(0)) {
            index = pool.shield{value: amount}(i.asset, units, i.inner, memo);
        } else {
            token.safeApproveWithRetry(address(pool), amount);
            index = pool.shield(i.asset, units, i.inner, memo);
        }
        emit Completed(address(box), i.asset, index, units, tip);
        _running = false;
    }

    /// The whole units this completion shields (at most 2^64 - 1) and the tip: the intent's `tip`, or a tenth of the
    /// balance if that is less. When the box holds more than 2^64 - 1 units the shielded part is bounded, and the tip is
    /// bounded with it to a tenth of the amount shielded. MAX_TIP_DIVISOR states the tip against what is shielded.
    function _split(Intent calldata i, address token, address box, uint256 unit)
        internal
        view
        returns (uint256 n, uint256 tip)
    {
        uint256 balance = token == address(0) ? box.balance : tokenBalance(token, box);
        tip = balance / MAX_TIP_DIVISOR;
        if (tip > i.tip) tip = i.tip;
        n = (balance - tip) / unit;
        if (n > type(uint64).max) {
            n = type(uint64).max;
            uint256 most = n * unit / MAX_TIP_DIVISOR;
            if (tip > most) tip = most;
        }
    }

    /// @notice Sends all of `token` (address(0) = ETH) in the intent's box to its refund address; returns the amount.
    ///         The refund address may call it at any time, anyone else only once block.timestamp is past the deadline.
    ///         Reverts BadRefund if the refund address is zero, this contract or the pool: the pool takes no plain ETH, so ETH
    ///         sent there would be force-sent in and counted by no balance.
    function refund(Intent calldata i, address token) external returns (uint256 amount) {
        if (_running) revert Busy();
        _running = true; // a token's transfer hook cannot re-enter `complete` or `refund` while the box is being emptied
        if (i.refund == address(0) || i.refund == address(this) || i.refund == address(pool)) revert BadRefund();
        if (msg.sender != i.refund && block.timestamp <= i.deadline) revert TooSoon();
        ShieldBox box = _box(i);
        amount = token == address(0) ? address(box).balance : tokenBalance(token, address(box));
        if (amount != 0) box.move(token, i.refund, amount);
        emit Refunded(address(box), token, i.refund, amount);
        _running = false;
    }

    function _salt(Intent calldata i) internal pure returns (bytes32) {
        return keccak256(abi.encode(i));
    }

    /// The intent's box, deployed now if it has no code yet (a box may hold funds before it exists).
    function _box(Intent calldata i) internal returns (ShieldBox) {
        bytes32 salt = _salt(i);
        address b = LibClone.predictDeterministicAddress(boxInitCodeHash, salt, address(this));
        if (b.code.length == 0) {
            bytes memory c = _initCode(boxCode);
            address made;
            assembly ("memory-safe") {
                made := create2(0, add(c, 0x20), mload(c), salt)
            }
            if (made != b) revert DeploymentFailed();
        }
        return ShieldBox(payable(b));
    }
}
