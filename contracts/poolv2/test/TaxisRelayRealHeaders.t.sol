// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {BitcoinHeaderRelay, BitcoinHeaderRelayBase} from "../src/BitcoinHeaderRelay.sol";

/// What the test drives of the compiled `TaxisLocks`.
interface IRealLocks {
    function reserve(bytes32 outputKey) external;
    function claim(
        bytes32 outputKey,
        bytes calldata newHeaders,
        bytes calldata headers,
        uint256 height,
        bytes calldata rawTx,
        bytes calldata proof,
        uint256 index,
        uint256 vout
    ) external;
    function show(
        bytes32 outputKey,
        bytes calldata newHeaders,
        bytes calldata headers,
        uint256 height,
        bytes calldata rawTx,
        bytes calldata proof,
        uint256 index,
        uint256 vout
    ) external returns (bytes32 paymentId, uint64 sats, address to, bytes32 ref, bytes32 blockHash);
    function locks(bytes32 outputKey)
        external
        view
        returns (address holder, uint64 sats, address reserver, bytes32 deposit, bytes32 redeemKey);
    function PROGRAM() external view returns (bytes2);
}

/// The lock contracts' claim path against the real header relay and real Bitcoin mainnet data: no stand-in for the header
/// chain. The relay is seeded at block 981,040 and fed the 24 headers up to 981,064; the payments are two real
/// transactions of block 981,052: the funding transaction of the claimant-bound lock test (a taproot output of 1,000
/// sats) and the first P2WSH payment of that block (an output a taproot lock must not take). Each is shown without its witness data,
/// with its merkle path and the block's coinbase and path, as `claim` takes them.
///
/// The data is `test/fixtures/real-claim.json`, made by `test/runs/gen_real_claim_fixture.py` from the mempool.space API (the
/// script checks proof of work, linkage, the merkle roots and every txid before it writes, and a second run writes the same
/// file); the lock contracts are the compiled ones of `taxis/sol`, built first:
///   (cd taxis/sol && forge build) && (cd contracts/poolv2 && forge test --match-contract TaxisRelayRealHeaders -vv)
contract TaxisRelayRealHeadersTest is Test {
    using stdJson for string;

    string constant OUT = "../../taxis/sol/out";
    string constant FIXTURE = "./test/fixtures/real-claim.json";
    /// Bitcoin mainnet's proof-of-work limit
    uint256 constant MAINNET_MAX_TARGET = 0x00000000ffff0000000000000000000000000000000000000000000000000000;
    /// what an Ethereum deploy of the lock contracts takes at least
    uint256 constant CONFIRMATIONS = 6;
    uint256 constant DELAY = 300;
    uint256 constant FED_AT = 20_000_000;
    uint256 constant ADVANCED_AT = 20_000_100;

    BitcoinHeaderRelay relay;
    IRealLocks locks; // TaxisLocks: taproot outputs
    address claimant = address(0xC1A1);

    // The fixture, read once into storage: a test must not call a cheatcode between `vm.expectRevert` and the call it guards.
    string fixture;
    /// every header after the checkpoint, up to the relay's tip
    bytes headers;
    uint256 firstHeight;
    uint256 payHeight;
    bytes32 paymentBlockHash;
    /// the block's coinbase without witness data, and its merkle path
    bytes coinbase;
    bytes32[] cbPath;
    /// the taproot payment: our own funding transaction
    string tTxid;
    bytes32 tKey;
    uint256 tIndex;
    uint256 tVout;
    uint256 tOtherVout;
    uint256 tSats;
    bytes tRaw;
    bytes tRawWitness;
    bytes32[] tPath;
    bytes tProof;
    /// the P2WSH payment
    string wTxid;
    bytes32 wProgram;
    uint256 wIndex;
    uint256 wVout;
    uint256 wSats;
    bytes wRaw;
    bytes wProof;

    function setUp() public {
        if (!vm.exists(string.concat(OUT, "/TaxisLocks.sol/TaxisLocks.json"))) vm.skip(true);
        fixture = vm.readFile(FIXTURE);
        _load();

        // the clock of a relay fed as the chain grows: just after the newest header
        vm.warp(uint256(_ts(headers, headers.length / 80 - 1)) + 300);
        vm.roll(FED_AT);
        relay = _newRelay();
        vm.roll(ADVANCED_AT);
        relay.advanceTip(headers);

        // the lock contracts as an Ethereum deploy has them: the least depth and wait it takes
        vm.chainId(1);
        locks = IRealLocks(_deploy("TaxisLocks", abi.encode(address(relay), CONFIRMATIONS, DELAY, address(0))));
    }

    function _load() internal {
        string memory f = fixture;
        assertEq(f.readUint(".confirmations"), CONFIRMATIONS);
        headers = f.readBytes(".headers");
        firstHeight = f.readUint(".checkpoint.height") + 1;
        payHeight = f.readUint(".paymentHeight");
        paymentBlockHash = f.readBytes32(".paymentBlockHash");
        coinbase = f.readBytes(".coinbase");
        cbPath = f.readBytes32Array(".coinbasePath");

        tTxid = f.readString(".taproot.txid");
        tKey = f.readBytes32(".taproot.outputKey");
        tIndex = f.readUint(".taproot.index");
        tVout = f.readUint(".taproot.vout");
        tOtherVout = f.readUint(".taproot.otherVout");
        tSats = f.readUint(".taproot.sats");
        tRaw = f.readBytes(".taproot.rawTx");
        tRawWitness = f.readBytes(".taproot.rawTxWitness");
        tPath = f.readBytes32Array(".taproot.path");
        tProof = abi.encode(tPath, coinbase, cbPath);

        wTxid = f.readString(".p2wsh.txid");
        wProgram = f.readBytes32(".p2wsh.program");
        wIndex = f.readUint(".p2wsh.index");
        wVout = f.readUint(".p2wsh.vout");
        wSats = f.readUint(".p2wsh.sats");
        wRaw = f.readBytes(".p2wsh.rawTx");
        wProof = abi.encode(f.readBytes32Array(".p2wsh.path"), coinbase, cbPath);
    }

    // ─────────── helpers ───────────

    function _newRelay() internal returns (BitcoinHeaderRelay) {
        string memory f = fixture;
        BitcoinHeaderRelayBase.Checkpoint memory c = BitcoinHeaderRelayBase.Checkpoint({
            epochStart: f.readUint(".checkpoint.epochStart"),
            target: uint256(f.readBytes32(".checkpoint.target")),
            epochStartTimestamp: f.readUint(".checkpoint.epochStartTimestamp"),
            hash: f.readBytes32(".checkpoint.hash"),
            height: f.readUint(".checkpoint.height"),
            work: 1 << 96,
            timestamp: uint32(f.readUint(".checkpoint.timestamp"))
        });
        bytes32[] memory hashes = f.readBytes32Array(".ancestorHashes");
        uint256[] memory stamps = f.readUintArray(".ancestorTimestamps");
        uint32[] memory times = new uint32[](stamps.length);
        for (uint256 i; i < stamps.length; ++i) {
            times[i] = uint32(stamps[i]);
        }
        return new BitcoinHeaderRelay(MAINNET_MAX_TARGET, c, hashes, times);
    }

    function _deploy(string memory name, bytes memory args) internal returns (address at) {
        bytes memory code = abi.encodePacked(vm.getCode(string.concat(OUT, "/", name, ".sol/", name, ".json")), args);
        assembly {
            at := create(0, add(code, 0x20), mload(code))
        }
        require(at != address(0), name);
    }

    function _ts(bytes memory hs, uint256 i) internal pure returns (uint32 t) {
        for (uint256 k = 4; k > 0; --k) {
            t = (t << 8) | uint8(hs[i * 80 + 68 + k - 1]);
        }
    }

    function _slice(bytes memory b, uint256 from, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; ++i) {
            out[i] = b[from + i];
        }
    }

    /// the payment's block and the `CONFIRMATIONS` blocks on it, as `claim` takes them
    function _chain() internal view returns (bytes memory) {
        return _chainFrom(payHeight);
    }

    function _chainFrom(uint256 height) internal view returns (bytes memory) {
        return _slice(headers, (height - firstHeight) * 80, (CONFIRMATIONS + 1) * 80);
    }

    function _reverse(bytes32 b) internal pure returns (bytes32 r) {
        for (uint256 i; i < 32; ++i) {
            r |= bytes32(uint256(uint8(b[i])) << (8 * i));
        }
    }

    /// the taproot payment shown to a lock version, to the lock named `outputKey`, at output `vout`
    function _claimTaproot(IRealLocks l, bytes32 outputKey, uint256 vout) internal {
        l.claim(outputKey, "", _chain(), payHeight, tRaw, tProof, tIndex, vout);
    }

    function _claimP2wsh(IRealLocks l, bytes32 program) internal {
        l.claim(program, "", _chain(), payHeight, wRaw, wProof, wIndex, wVout);
    }

    /// the last of the wait: the payment's confirming block has been on the relay's chain for `DELAY` Ethereum blocks
    function _waited() internal {
        vm.roll(ADVANCED_AT + DELAY);
    }

    // ─────────── the relay and the data ───────────

    function test_theRelayFollowsTheRealChainAndKnowsThePaymentsBlock() public view {
        assertEq(relay.tipHeight(), firstHeight + headers.length / 80 - 1);
        bytes32 blockHash = sha256(abi.encodePacked(sha256(_slice(headers, (payHeight - firstHeight) * 80, 80))));
        assertEq(blockHash, paymentBlockHash);
        assertEq(relay.blockHeight(blockHash), payHeight);
        // verifyBlock returns the merkle root in the payment's header: the root every path of the fixture climbs to
        bytes32 root = relay.verifyBlock(_chain(), payHeight, CONFIRMATIONS);
        assertEq(root, bytes32(_slice(headers, (payHeight - firstHeight) * 80 + 36, 32)));
        assertEq(locks.PROGRAM(), bytes2(0x5120));
    }

    // ─────────── a real payment is claimed ───────────

    function test_aRealTaprootPaymentIsClaimed() public {
        vm.startPrank(claimant);
        locks.reserve(tKey);
        _waited();
        _claimTaproot(locks, tKey, tVout);
        vm.stopPrank();

        (address holder, uint64 sats, address reserver, bytes32 deposit, bytes32 redeemKey) = locks.locks(tKey);
        assertEq(holder, claimant);
        assertEq(reserver, claimant);
        assertEq(sats, tSats);
        assertEq(tSats, 1000);
        assertEq(redeemKey, bytes32(0));
        // the txid of the funding transaction, in internal byte order
        assertEq(vm.toString(_reverse(deposit)), string.concat("0x", tTxid));
    }

    function test_aRealP2wshPaymentIsNotAPaymentToATaprootLock() public {
        vm.startPrank(claimant);
        locks.reserve(wProgram);
        _waited();
        // a lock named by the P2WSH payment's 32 bytes: the output is 0020 <program>, and the locks read 5120 <key>
        assertGt(wSats, 0);
        vm.expectRevert(bytes4(keccak256("NotPaid()")));
        _claimP2wsh(locks, wProgram);
        vm.stopPrank();
    }

    function test_headersThatComeWithTheClaimHaveNotWaited() public {
        // a relay that has only its checkpoint: the claim would feed it the 24 headers in the same call
        vm.roll(FED_AT);
        BitcoinHeaderRelay fresh = _newRelay();
        IRealLocks l = IRealLocks(_deploy("TaxisLocks", abi.encode(address(fresh), CONFIRMATIONS, DELAY, address(0))));
        vm.startPrank(claimant);
        l.reserve(tKey);
        vm.roll(ADVANCED_AT);
        vm.expectRevert(bytes4(keccak256("TooSoon()")));
        l.claim(tKey, headers, _chain(), payHeight, tRaw, tProof, tIndex, tVout);
        vm.stopPrank();

        // the revert undid the headers: send them on their own, and the wait runs from this Ethereum block
        fresh.advanceTip(headers);
        vm.roll(ADVANCED_AT + DELAY - 1);
        vm.prank(claimant);
        vm.expectRevert(bytes4(keccak256("TooSoon()")));
        l.claim(tKey, "", _chain(), payHeight, tRaw, tProof, tIndex, tVout);
        vm.roll(ADVANCED_AT + DELAY);
        vm.prank(claimant);
        l.claim(tKey, "", _chain(), payHeight, tRaw, tProof, tIndex, tVout);
        (address holder,,,,) = l.locks(tKey);
        assertEq(holder, claimant);
    }

    // ─────────── what the real chain data refuses ───────────

    function test_theWaitIsThatManyEthereumBlocksAndNoMore() public {
        vm.startPrank(claimant);
        locks.reserve(tKey);
        vm.roll(ADVANCED_AT + DELAY - 1);
        vm.expectRevert(bytes4(keccak256("TooSoon()")));
        _claimTaproot(locks, tKey, tVout);
        vm.roll(ADVANCED_AT + DELAY);
        _claimTaproot(locks, tKey, tVout);
        vm.stopPrank();
    }

    function test_aPathOrPositionThatIsNotThePaymentsIsNotInTheBlock() public {
        vm.startPrank(claimant);
        locks.reserve(tKey);
        _waited();
        bytes32[] memory path = tPath;
        bytes32[] memory cbp = cbPath;
        bytes memory cb = coinbase;

        // the neighbour's position
        vm.expectRevert(bytes4(keccak256("NotInBlock()")));
        locks.claim(tKey, "", _chain(), payHeight, tRaw, tProof, tIndex + 1, tVout);
        // one bit of one sibling on the payment's path
        path[3] = bytes32(uint256(path[3]) ^ 1);
        vm.expectRevert(bytes4(keccak256("NotInBlock()")));
        locks.claim(tKey, "", _chain(), payHeight, tRaw, abi.encode(path, cb, cbp), tIndex, tVout);
        path[3] = tPath[3];
        // one bit of a sibling on the coinbase's path
        cbp[5] = bytes32(uint256(cbp[5]) ^ 1);
        vm.expectRevert(bytes4(keccak256("NotInBlock()")));
        locks.claim(tKey, "", _chain(), payHeight, tRaw, abi.encode(path, cb, cbp), tIndex, tVout);
        cbp[5] = cbPath[5];
        // both paths one step short of the tree's depth: they climb to an inner node, not to the root
        bytes32[] memory shortPath = new bytes32[](path.length - 1);
        bytes32[] memory shortCb = new bytes32[](path.length - 1);
        for (uint256 i; i < shortPath.length; ++i) {
            shortPath[i] = path[i];
            shortCb[i] = cbp[i];
        }
        vm.expectRevert(bytes4(keccak256("NotInBlock()")));
        locks.claim(tKey, "", _chain(), payHeight, tRaw, abi.encode(shortPath, cb, shortCb), tIndex, tVout);
        // the transaction with its witness data hashes to its wtxid, which is not in the tree
        vm.expectRevert(bytes4(keccak256("NotInBlock()")));
        locks.claim(tKey, "", _chain(), payHeight, tRawWitness, tProof, tIndex, tVout);
        // and the right path at the right position, with the same arguments otherwise, is taken
        locks.claim(tKey, "", _chain(), payHeight, tRaw, abi.encode(path, cb, cbp), tIndex, tVout);
        vm.stopPrank();
    }

    function test_theCoinbaseCannotStandInForThePayment() public {
        vm.startPrank(claimant);
        locks.reserve(tKey);
        _waited();
        // position 0 is the coinbase: it pays no lock
        vm.expectRevert(bytes4(keccak256("BadTx()")));
        locks.claim(tKey, "", _chain(), payHeight, coinbase, abi.encode(cbPath, coinbase, cbPath), 0, 0);
        // a payment offered as the block's coinbase is not shaped like one
        vm.expectRevert(bytes4(keccak256("BadTx()")));
        locks.claim(tKey, "", _chain(), payHeight, tRaw, abi.encode(tPath, tRaw, cbPath), tIndex, tVout);
        vm.stopPrank();
    }

    function test_aHeaderTheRelayNeverStoredIsRefused() public {
        vm.startPrank(claimant);
        locks.reserve(tKey);
        _waited();
        bytes memory chain = _chain();
        chain[76] = bytes1(uint8(chain[76]) ^ 1); // the payment block's nonce: another block, with no stored target
        vm.expectRevert(BitcoinHeaderRelayBase.UnknownEpoch.selector);
        locks.claim(tKey, "", chain, payHeight, tRaw, tProof, tIndex, tVout);
        vm.stopPrank();
    }

    function test_tooFewBlocksOnThePaymentAreRefused() public {
        vm.startPrank(claimant);
        locks.reserve(tKey);
        _waited();
        bytes memory six = _slice(headers, (payHeight - firstHeight) * 80, CONFIRMATIONS * 80);
        vm.expectRevert(BitcoinHeaderRelayBase.InvalidChainLength.selector);
        locks.claim(tKey, "", six, payHeight, tRaw, tProof, tIndex, tVout);
        vm.stopPrank();
    }

    /// A run does not have to reach the tip: a payment is shown with its own block and the confirmations above it, however far
    /// the relay's chain has grown since.
    function test_aChainThatEndsBelowTheTipIsAnchored() public view {
        // the seven blocks from one lower, under their own height: the last is seven below the relay's tip
        bytes memory lower = _chainFrom(payHeight - 1);
        assertEq(relay.tipHeight(), payHeight - 1 + CONFIRMATIONS + 7, "the run ends seven below the tip");
        bytes32 root = relay.verifyBlock(lower, payHeight - 1, CONFIRMATIONS);
        bytes32 inHeader;
        assembly ("memory-safe") {
            inHeader := mload(add(add(lower, 32), 36))
        }
        assertEq(root, inHeader, "the merkle root of the run's first header");
    }

    /// That lower run anchors, and it does not show the payment: the payment is in the block above its first.
    function test_aLowerChainDoesNotShowThePayment() public {
        vm.startPrank(claimant);
        locks.reserve(tKey);
        _waited();
        bytes memory lower = _chainFrom(payHeight - 1);
        vm.expectRevert(bytes4(keccak256("NotInBlock()")));
        locks.claim(tKey, "", lower, payHeight - 1, tRaw, tProof, tIndex, tVout);
        vm.stopPrank();
    }

    function test_aHeightThatIsNotTheChainsIsNotAnchored() public {
        vm.startPrank(claimant);
        locks.reserve(tKey);
        _waited();
        // the right seven blocks under a height one too high: the relay's block at that end is another one
        vm.expectRevert(BitcoinHeaderRelayBase.ChainNotAnchored.selector);
        locks.claim(tKey, "", _chain(), payHeight + 1, tRaw, tProof, tIndex, tVout);
        vm.stopPrank();
    }

    function test_aPaymentToAnotherLockOrAnotherOutputIsNotPaid() public {
        vm.startPrank(claimant);
        bytes32 other = bytes32(uint256(tKey) ^ 1);
        locks.reserve(other);
        locks.reserve(tKey);
        _waited();
        // the funding transaction pays a different key at its output 0
        vm.expectRevert(bytes4(keccak256("NotPaid()")));
        _claimTaproot(locks, other, tVout);
        // its other output is a P2WPKH change output
        vm.expectRevert(bytes4(keccak256("NotPaid()")));
        _claimTaproot(locks, tKey, tOtherVout);
        // and it has no third output
        vm.expectRevert(bytes4(keccak256("NotPaid()")));
        _claimTaproot(locks, tKey, 2);
        vm.stopPrank();
    }

    function test_aLockNobodyReservedOrSomeoneElseReservedIsNotClaimed() public {
        _waited();
        vm.expectRevert(bytes4(keccak256("NotReserver()")));
        _claimTaproot(locks, tKey, tVout);
        vm.prank(address(0xBEEF));
        locks.reserve(tKey);
        vm.prank(claimant);
        vm.expectRevert(bytes4(keccak256("NotReserver()")));
        _claimTaproot(locks, tKey, tVout);
    }

    function test_aClaimIsTakenOnce() public {
        vm.startPrank(claimant);
        locks.reserve(tKey);
        _waited();
        _claimTaproot(locks, tKey, tVout);
        vm.expectRevert(bytes4(keccak256("AlreadyClaimed()")));
        _claimTaproot(locks, tKey, tVout);
        vm.stopPrank();
    }

    // ─────────── a pool that mints for every payment shown ───────────

    function test_aRealPaymentWithoutTheMintRecordMintsNothing() public {
        // a pool-style deploy: one account reserves, and `show` wants the OP_RETURN that names who the payment is for
        address pool = address(0xB001);
        IRealLocks l = IRealLocks(_deploy("TaxisLocks", abi.encode(address(relay), CONFIRMATIONS, DELAY, pool)));
        vm.startPrank(pool);
        l.reserve(tKey);
        _waited();
        // the real transaction, the real chain and the real path all pass; the record is not there
        vm.expectRevert(bytes4(keccak256("NoMint()")));
        l.show(tKey, "", _chain(), payHeight, tRaw, tProof, tIndex, tVout);
        vm.stopPrank();
    }
}
