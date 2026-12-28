// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {BitcoinHeaderRelay, BitcoinHeaderRelayBase} from "poolv2/BitcoinHeaderRelay.sol";

interface Vm {
    function startBroadcast(address) external;
    function stopBroadcast() external;
    function envExists(string calldata) external view returns (bool);
    function envAddress(string calldata) external view returns (address);
    function envUint(string calldata) external view returns (uint256);
    function envBytes(string calldata) external view returns (bytes memory);
}

/// @notice Deploys the pool suite's `BitcoinHeaderRelay` for a Bitcoin TEST network (signet by default) on an Ethereum
///         test chain, for a rehearsal of txBTC. `contracts/poolv2/script/DeployHeaderRelay.s.sol` fixes Bitcoin mainnet's
///         proof-of-work limit and deploys through CreateX; this takes the network's limit (`RELAY_MAX_TARGET`, signet's
///         by default) and deploys with a plain CREATE. The checkpoint is built from raw headers exactly as that script's
///         `checkpointFrom` builds it, so no hash, timestamp or target is typed by hand.
///
///         Environment:
///           RELAY_DEPLOYER        the account that broadcasts
///           RELAY_EPOCH_HEADERS   0x + every 80-byte header from the first block of the checkpoint's difficulty epoch
///                                 (height - height % 2016) up to and including the checkpoint block, oldest first
///                                 (`fetch-headers.sh <epoch start> <checkpoint>` prints them)
///           RELAY_ANCHOR_HEIGHT   the checkpoint block's height, 10 to 2014 blocks into its epoch
///           RELAY_ANCHOR_WORK     optional: the checkpoint's cumulative chainwork. Left out, the work of the epoch's
///                                 blocks up to the checkpoint is used: the relay only compares the work of branches
///                                 above the checkpoint, so the starting figure decides nothing.
///           RELAY_MAX_TARGET      optional: the network's proof-of-work limit (signet's when left out)
///           RELAY_ADDRESS         optional: a landed relay; the run then only checks it against the checkpoint
///
///         The script checks that every header meets the proof of work of its own nBits, that they link and share one
///         nBits, and that there are as many as the height says. It cannot check that they are the network's own: compare
///         the printed hash and height with an explorer. It refuses Ethereum mainnet.
///
///         The relay counts as fed for 3 hours from deployment: start `feed.sh` at once.
contract DeploySignetRelay {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    address internal constant CONSOLE = 0x000000000000000000636F6e736F6c652e6c6f67;

    /// signet's proof-of-work limit (nBits 0x1e0377ae)
    uint256 public constant SIGNET_MAX_TARGET = 0x00000377ae000000000000000000000000000000000000000000000000000000;

    function run() external returns (address relay) {
        require(block.chainid != 1, "this deploys a relay for a Bitcoin test network: not on Ethereum mainnet");
        uint256 maxTarget = vm.envExists("RELAY_MAX_TARGET") ? vm.envUint("RELAY_MAX_TARGET") : SIGNET_MAX_TARGET;
        (BitcoinHeaderRelayBase.Checkpoint memory c, bytes32[] memory hashes, uint32[] memory times) = checkpointFrom(
            vm.envBytes("RELAY_EPOCH_HEADERS"),
            vm.envUint("RELAY_ANCHOR_HEIGHT"),
            vm.envExists("RELAY_ANCHOR_WORK") ? vm.envUint("RELAY_ANCHOR_WORK") : 0,
            maxTarget
        );
        bool fresh = !vm.envExists("RELAY_ADDRESS");
        if (fresh) {
            vm.startBroadcast(vm.envAddress("RELAY_DEPLOYER"));
            relay = address(new BitcoinHeaderRelay(maxTarget, c, hashes, times));
            vm.stopBroadcast();
        } else {
            relay = vm.envAddress("RELAY_ADDRESS");
            require(relay.code.length != 0, "RELAY_ADDRESS has no code on this chain");
        }
        check(relay, maxTarget, c, hashes, times, fresh);

        _log("chain", block.chainid);
        _log("header relay", relay);
        _log("proof-of-work limit", bytes32(maxTarget));
        _log("checkpoint height", c.height);
        _log("checkpoint hash (internal byte order; explorers show it reversed)", c.hash);
        _log("checkpoint work", c.work);
        _log("checkpoint timestamp", uint256(c.timestamp));
        _log("epoch start height", c.epochStart);
        _log("epoch start timestamp", c.epochStartTimestamp);
        _log("epoch target", bytes32(c.target));
    }

    /// `DeployHeaderRelay.checkpointFrom`, with the network's limit as an argument and the work optional.
    function checkpointFrom(bytes memory headers, uint256 height, uint256 work, uint256 maxTarget)
        public
        pure
        returns (BitcoinHeaderRelayBase.Checkpoint memory c, bytes32[] memory hashes, uint32[] memory times)
    {
        uint256 into = height % 2016;
        require(into >= 10 && into <= 2014, "RELAY_ANCHOR_HEIGHT must be 10..2014 blocks into its epoch");
        require(headers.length == (into + 1) * 80, "RELAY_EPOCH_HEADERS must run from the epoch's first block to RELAY_ANCHOR_HEIGHT");

        hashes = new bytes32[](10);
        times = new uint32[](10);
        bytes32 h;
        uint32 ts;
        uint32 epochBits;
        for (uint256 i; i <= into; ++i) {
            if (i != 0) require(_prevOf(headers, i) == h, "the checkpoint headers do not link");
            uint32 bits;
            uint256 target;
            (h, ts, bits, target) = _read(headers, i, maxTarget);
            if (i == 0) {
                (epochBits, c.target, c.epochStartTimestamp) = (bits, target, ts);
            } else {
                require(bits == epochBits, "a checkpoint header is not at the epoch header's difficulty");
            }
            if (i < into && i + 10 >= into) (hashes[into - 1 - i], times[into - 1 - i]) = (h, ts);
        }
        c.epochStart = height - into;
        c.height = height;
        // the work of one block at this target, as the relay counts it (2^256 / (target + 1)), times the epoch's blocks so far
        c.work = work != 0 ? work : (into + 1) * ((~c.target) / (c.target + 1) + 1);
        c.hash = h;
        c.timestamp = ts;
    }

    /// the landed relay holds this checkpoint and this limit; a fresh one has it as its tip
    function check(
        address relay,
        uint256 maxTarget,
        BitcoinHeaderRelayBase.Checkpoint memory c,
        bytes32[] memory hashes,
        uint32[] memory times,
        bool fresh
    ) public view {
        BitcoinHeaderRelay r = BitcoinHeaderRelay(relay);
        require(r.MAX_TARGET() == maxTarget, "header-relay MAX_TARGET");
        require(r.anchorTip() == c.hash, "header-relay checkpoint hash");
        require(r.blockHeight(c.hash) == c.height, "header-relay checkpoint height");
        require(r.blockWork(c.hash) == c.work, "header-relay checkpoint work");
        require(r.blockTarget(c.hash) == c.target, "header-relay checkpoint target");
        require(r.blockTimestamp(c.hash) == c.timestamp, "header-relay checkpoint timestamp");
        require(r.epochStartTs(c.hash) == c.epochStartTimestamp, "header-relay epoch start timestamp");
        bytes32 child = c.hash;
        for (uint256 i; i < hashes.length; ++i) {
            require(r.blockParent(child) == hashes[i] && r.blockTimestamp(hashes[i]) == times[i], "header-relay median-time window");
            child = hashes[i];
        }
        if (fresh) require(r.tip() == c.hash, "header-relay tip");
        // the relay has `canonicalSince`, which the txBTC locks contract needs for its wait
        r.canonicalSince(c.hash);
    }

    function _prevOf(bytes memory headers, uint256 i) internal pure returns (bytes32 prev) {
        uint256 off = 36 + i * 80;
        assembly ("memory-safe") {
            prev := mload(add(headers, off))
        }
    }

    /// The hash (internal byte order), timestamp and nBits of header `i`, and the target its nBits encodes. Reverts unless
    /// nBits has an exponent of 4..32, a clear sign bit and a non-zero mantissa, the target is at most `maxTarget`, and the
    /// hash, read as a little-endian number, is at most the target.
    function _read(bytes memory headers, uint256 i, uint256 maxTarget)
        internal
        pure
        returns (bytes32 hash, uint32 ts, uint32 bits, uint256 target)
    {
        bytes memory h = new bytes(80);
        for (uint256 k; k < 80; ++k) {
            h[k] = headers[i * 80 + k];
        }
        hash = sha256(abi.encodePacked(sha256(h)));
        ts = _le32(h, 68);
        bits = _le32(h, 72);
        uint256 exp = bits >> 24;
        require(exp > 3 && exp <= 32 && bits & 0x00800000 == 0, "a header carries an unusable nBits");
        target = uint256(bits & 0x7fffff) << (8 * (exp - 3));
        require(target != 0 && target <= maxTarget, "a header's target is outside the network's range");
        uint256 asNumber;
        for (uint256 k; k < 32; ++k) {
            asNumber |= uint256(uint8(hash[k])) << (8 * k);
        }
        require(asNumber <= target, "a header does not meet its own proof of work");
    }

    function _le32(bytes memory b, uint256 off) internal pure returns (uint32) {
        return uint32(uint8(b[off])) | uint32(uint8(b[off + 1])) << 8 | uint32(uint8(b[off + 2])) << 16 | uint32(uint8(b[off + 3])) << 24;
    }

    function _log(string memory s, address a) internal view {
        (bool ok,) = CONSOLE.staticcall(abi.encodeWithSignature("log(string,address)", s, a));
        ok;
    }

    function _log(string memory s, uint256 a) internal view {
        (bool ok,) = CONSOLE.staticcall(abi.encodeWithSignature("log(string,uint256)", s, a));
        ok;
    }

    /// the console has no `log(string,bytes32)`: the 32 bytes go as 0x and 64 hex characters
    function _log(string memory s, bytes32 a) internal view {
        bytes memory out = new bytes(66);
        bytes16 digits = "0123456789abcdef";
        (out[0], out[1]) = (bytes1("0"), bytes1("x"));
        for (uint256 i; i < 32; ++i) {
            out[2 + 2 * i] = digits[uint8(a[i]) >> 4];
            out[3 + 2 * i] = digits[uint8(a[i]) & 15];
        }
        (bool ok,) = CONSOLE.staticcall(abi.encodeWithSignature("log(string,string)", s, string(out)));
        ok;
    }
}
