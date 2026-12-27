// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @title BitcoinHeaderRelayBase
/// @notice Bitcoin light client with heaviest-chain fork choice. No owner and no privileged calls: the checkpoint is fixed by the
///         constructor, and from then on the only state-changing function is the permissionless `advanceTip`.
///
///         `advanceTip` takes consecutive 80-byte headers that extend a stored block and checks each one as Bitcoin does: the hash
///         is at most the target; `nBits` is exactly the compact encoding of the target the header's branch requires (its parent's
///         inside a 2016-block epoch, retargeted at each epoch boundary); the timestamp is above the median time past of the
///         previous 11 blocks and at most two hours past `block.timestamp`. A header's version and its transactions are not
///         examined. The tip is the stored block with the most cumulative work, and a chain with equal work does not replace it.
///
///         On top of that this relay answers `canonicalSince(blockHash)`: the Ethereum block since which a Bitcoin block has been
///         continuously on the relay's canonical chain. Consumers that wait a number of Ethereum blocks before acting on a Bitcoin
///         block read it, so their wait restarts by itself whenever the block leaves the canonical chain, whoever moved the tip.
///
///         How it is kept, at O(log n) cost per operation and for reorgs of any depth:
///         - every stored block carries a jump pointer to an ancestor (skew-binary spacing, a function of height alone), so
///           the canonical block at a height, and the fork point of two tips, are found in O(log n) reads;
///         - every tip change records (fork height, Ethereum block): all heights above the fork height have a new canonical
///           block, or a first one, as of that Ethereum block. The records are a stack with strictly increasing fork
///           heights (a new record supersedes every older one at or above its fork height, found by binary search), so
///           "when did height h last get its canonical block" is one binary search.
///         A canonical block has been canonical continuously since the last record whose fork height is below its own.
///
///         A consumer's waiting period only means something if the relay's tip kept rising while it ran, so a relay that has
///         fallen behind shows it at its next tip change, and not before: until then `canonicalSince` answers as it did. Every block the tip gains keeps the relay counted as fed for BLOCK_CREDIT longer, up to
///         MAX_CREDIT ahead of now, but only while the new tip is near Bitcoin's present: its median time past within
///         FRESH_WINDOW of `block.timestamp`. Old blocks, however real, earn nothing, so a relay that has fallen behind is
///         not kept counted as fed by the past handed to it one block at a time, before a quarantine or during one.
///         A tip change that arrives after that time has run out starts a quarantine of
///         QUARANTINE_BLOCKS Ethereum blocks: until it ends, every block made canonical is dated to its end, so
///         `canonicalSince` can be greater than `block.number` and a consumer's wait starts only when the quarantine is over.
///         A quarantine begins with the relay counted as fed for MAX_CREDIT ahead, so only a further gap longer than that starts another.
///         A quarantine refuses nothing and ends by itself: once its end has passed, blocks are dated to the Ethereum block of
///         their tip change again, until the relay next falls behind.
///
///         The checkpoint is trusted: its hash, height, cumulative work and timestamps, and the 10 blocks below it, are public
///         Bitcoin data that the relay cannot check. No block below the checkpoint is stored with work, so a header whose parent
///         is below it is refused (`UnknownParent`). Difficulty targets and epoch-start timestamps are stored per block, so
///         reorgs follow ordinary heaviest-chain fork choice, across retarget boundaries included.
abstract contract BitcoinHeaderRelayBase {
    // ──────────────────── Constants ────────────────────

    /// Blocks per difficulty epoch: a block takes its parent's target, except at a height that is a multiple of this.
    uint256 public constant EPOCH_LENGTH = 2016;
    /// The time an epoch is meant to take, in seconds (14 days): a retarget scales the target by the epoch's real timespan over it.
    uint256 public constant TARGET_TIMESPAN = 14 * 24 * 60 * 60;
    /// The network's proof-of-work limit: the largest (easiest) target the checkpoint, a retarget or a header may have. It is a
    /// constructor argument because it belongs to the network: Bitcoin mainnet's is
    /// 0x00000000ffff0000000000000000000000000000000000000000000000000000, and a network with easier blocks needs a larger one.
    /// A limit above 2^256 / 4,838,400 (about 2^233.79) works only inside one epoch: a retarget multiplies the old target by a
    /// timespan of up to 4,838,400 seconds in 256 bits (`_retargetTarget`), so a chain whose target is above that bound at a
    /// retarget stops there (the product overflows and the call reverts, for good). Mainnet's limit is below 2^224, and its
    /// product below 2^247.
    uint256 public immutable MAX_TARGET;
    /// How much longer the relay counts as fed for each block its tip gains. Three times Bitcoin's target spacing.
    uint256 public constant BLOCK_CREDIT = 30 minutes;
    /// The most fed time the relay can hold ahead of now: the longest its tip can go without gaining a block before the relay has
    /// fallen behind.
    uint256 public constant MAX_CREDIT = 3 hours;
    /// How far behind `block.timestamp` a tip's median time past may lie for a block the tip gains to count as feeding. Bitcoin's
    /// own median time past runs about an hour behind; a tip further back than this is the past being replayed, not Bitcoin's
    /// present, and earns no fed time.
    uint256 public constant FRESH_WINDOW = 6 hours;
    /// The length of a quarantine in Ethereum blocks (about a day at 12-second slots), counted from the tip change that follows the
    /// relay falling behind.
    uint256 public constant QUARANTINE_BLOCKS = 7200;

    // ──────────────────── Storage ────────────────────

    /// The checkpoint's difficulty epoch number (its first height / EPOCH_LENGTH). The relay does not read it.
    uint256 public genesisEpoch;

    /// The canonical tip: the stored block with the most cumulative work (the first one seen wins a tie), with its height and work.
    bytes32 public tip;
    /// The tip's height.
    uint256 public tipHeight;
    /// The tip's cumulative work.
    uint256 public tipWork;

    /// A block's parent; the checkpoint's ancestors have one too, except the oldest.
    mapping(bytes32 => bytes32) public blockParent;

    /// The checkpoint block. Every block the relay stores with work descends from it.
    bytes32 public anchorTip;

    /// An ancestor of each stored block (the checkpoint points to itself), for O(log n) ancestor lookups.
    mapping(bytes32 => bytes32) public blockJump;

    /// What the relay holds for a block besides its parent and its jump pointer, in one storage word: a stored header takes three
    /// slots. `blockWork`, `blockHeight`, `blockTimestamp`, `blockTarget` and `epochStartTs` read it.
    ///
    /// Work has 128 bits and a height 32, and a header that would pass either is refused (`RecordOverflow`), never stored cut
    /// short. Bitcoin reaches neither: its whole chain held about 2^96.5 work at block 981,000 and a block added about 2^79, so
    /// 2^128 is about 2^49 blocks away at that difficulty (eleven billion years of ten-minute blocks, and eleven thousand if
    /// every block were a million times harder), and work is only counted for a header whose hash meets its target, so no
    /// chain gets there without about 2^128 hashes. 2^32 blocks are 81,000 years of ten-minute blocks.
    ///
    /// A header's time is its own 32 bits (seconds since 1970, the last of them on 7 February 2106), stored and compared as
    /// they are. A header whose time has wrapped around is not above the median time past of the blocks under it and is
    /// refused (`InvalidTimestamp`), so the relay takes no header dated past that day. From FRESH_WINDOW after that day no
    /// tip's median time past is within FRESH_WINDOW of `block.timestamp`, and no block counts as feeding.
    struct BlockRecord {
        /// Cumulative work up to and including the block; 0 for a block that is not stored, the checkpoint's ancestors among them.
        uint128 work;
        /// Height of a stored block; 0 for a block that is not stored.
        uint32 height;
        /// Header timestamp, held for every stored block and for the checkpoint's ancestors: the median time past reads it.
        uint32 timestamp;
        /// The difficulty target the block was mined at, on its own branch, as its `nBits`: its parent's inside an epoch, and
        /// at an epoch's first block the retarget of that branch's finished epoch. Every target the relay stores is the exact
        /// decoding of its own `nBits` (the constructor checks the checkpoint's, a retarget ends in `_bitsToTarget`, the rest
        /// is inherited), so `_targetOf` gives it back whole. 0 for a block that is not stored.
        uint32 bits;
        /// The timestamp of the first block of the block's own epoch: the start time of the retarget on that block's branch. A
        /// block takes its parent's value inside an epoch and its own timestamp when it opens one (height % EPOCH_LENGTH == 0);
        /// the checkpoint's is the epoch-start timestamp given to the constructor.
        uint32 epochStartTs;
    }

    mapping(bytes32 => BlockRecord) internal blockRecord;

    /// A tip change: every height above `forkHeight` got a new (or its first) canonical block, dated `ethBlock`: the Ethereum block
    /// of the change, or the end of the quarantine while one is running.
    struct TipChange {
        uint128 forkHeight;
        uint128 ethBlock;
    }

    /// `tipChanges[0..tipChangeCount)`, fork heights strictly increasing. Entries at or past the count are dead. Entry 0 is the
    /// checkpoint's (fork height one below it) and is never replaced.
    mapping(uint256 => TipChange) internal tipChanges;
    uint256 internal tipChangeCount;

    /// The relay counts as fed up to this time (a Unix timestamp in seconds).
    uint64 public fedUntil;
    /// The Ethereum block the current or latest quarantine ends at (0 before the first).
    uint64 public quarantineEnd;

    // ──────────────────── Block records ────────────────────

    /// @notice Cumulative work up to and including the block; 0 for a block that is not stored, the checkpoint's ancestors among
    ///         them.
    function blockWork(bytes32 blockHash) external view returns (uint256) {
        return blockRecord[blockHash].work;
    }

    /// @notice Height of a stored block; 0 for a block that is not stored.
    function blockHeight(bytes32 blockHash) external view returns (uint256) {
        return blockRecord[blockHash].height;
    }

    /// @notice Header timestamp of a stored block or of one of the checkpoint's ancestors; 0 for any other hash.
    function blockTimestamp(bytes32 blockHash) external view returns (uint32) {
        return blockRecord[blockHash].timestamp;
    }

    /// @notice The difficulty target a stored block was mined at, on its own branch; 0 for a block that is not stored.
    function blockTarget(bytes32 blockHash) external view returns (uint256) {
        return _targetOf(blockRecord[blockHash].bits);
    }

    /// @notice The timestamp of the first block of a stored block's own epoch; 0 for a block that is not stored.
    function epochStartTs(bytes32 blockHash) external view returns (uint32) {
        return blockRecord[blockHash].epochStartTs;
    }

    /// A block's record, or `RecordOverflow` for a work or a height it cannot hold.
    function _record(uint256 work, uint256 height, uint32 timestamp, uint32 bits, uint32 epochStart)
        internal
        pure
        returns (BlockRecord memory)
    {
        if (work > type(uint128).max || height > type(uint32).max) revert RecordOverflow();
        return BlockRecord(uint128(work), uint32(height), timestamp, bits, epochStart);
    }

    /// The target a record's `bits` stands for, and 0 for the 0 of a block that is not stored. A record's `bits` is always
    /// `_targetToCompact` of a target `_bitsToTarget` returned, so this is that target and none of `_bitsToTarget`'s refusals
    /// can apply to it.
    function _targetOf(uint32 bits) internal pure returns (uint256) {
        uint256 exp = bits >> 24;
        uint256 mantissa = bits & 0x7fffff;
        return exp <= 3 ? mantissa >> (8 * (3 - exp)) : mantissa << (8 * (exp - 3));
    }

    // ──────────────────── Events ────────────────────

    /// The checkpoint was set: its epoch number, that epoch's target and the checkpoint block's hash.
    event Genesis(uint256 indexed epoch, uint256 target, bytes32 tipHash);
    /// The tip changed, by extension or by a reorg to a chain with more work: the new tip, its height and its cumulative work.
    event TipAdvanced(bytes32 indexed newTip, uint256 newHeight, uint256 newWork);

    // ──────────────────── Errors ────────────────────

    /// A hash above its target, an `nBits` that is not the exact encoding of the expected target, or an `nBits` exponent above 32.
    error InvalidPoW();
    /// A block with no stored target: `verifyBlock` was given a header the relay has not stored.
    error UnknownEpoch();
    /// The checkpoint's hash or work is zero.
    error InvalidAnchor();
    /// A target or `nBits` that is zero, has its sign bit set or is above `MAX_TARGET`, or a checkpoint target that is not canonical.
    error InvalidTarget();
    /// The first header does not extend a stored block.
    error UnknownParent();
    /// `verifyBlock`'s header run does not end on the canonical chain at the height it was given under.
    error ChainNotAnchored();
    /// A header time more than two hours past `block.timestamp` or not above the median time past, or an invalid timestamp or
    /// ancestor hash in the constructor.
    error InvalidTimestamp();
    /// A header batch that is empty, is not a multiple of 80 bytes or (`verifyBlock`) is shorter than `1 + confirmations`; or a
    /// constructor epoch start, height or ancestor count that does not fit.
    error InvalidChainLength();
    /// A header that does not point at the one before it.
    error InvalidHeaderChain();
    /// A cumulative work of 2^128 or more, or a height of 2^32 or more: a block's record cannot hold it (see `BlockRecord`).
    error RecordOverflow();

    // ──────────────────── Constructor ────────────────────

    /// The trusted starting point: public Bitcoin data that the relay cannot check.
    struct Checkpoint {
        /// Height of the first block of the checkpoint's difficulty epoch (a multiple of EPOCH_LENGTH).
        uint256 epochStart;
        /// That epoch's difficulty target (compact-canonical).
        uint256 target;
        /// Header timestamp of the block at `epochStart`, exact to the second: it sets the first retarget.
        uint256 epochStartTimestamp;
        /// The checkpoint block: hash (internal byte order), height, cumulative work, own header timestamp.
        bytes32 hash;
        uint256 height;
        uint256 work;
        uint32 timestamp;
    }

    /// Stores the checkpoint as the tip, and the 10 blocks below it that complete its median-time-past window.
    /// @param maxTarget_         the network's proof-of-work limit (`MAX_TARGET`), non-zero.
    /// @param c                  the checkpoint: inside its epoch and not the epoch's last block, with a canonical target not above
    ///                           `maxTarget_`, a timestamp not before the epoch's first block's, a work below 2^128 and a height
    ///                           below 2^32.
    /// @param ancestorHashes     the 10 hashes below the checkpoint, its parent first: with the checkpoint itself they are
    ///                           the full 11-block median-time-past window.
    /// @param ancestorTimestamps the matching header timestamps, same order.
    constructor(
        uint256 maxTarget_,
        Checkpoint memory c,
        bytes32[] memory ancestorHashes,
        uint32[] memory ancestorTimestamps
    ) {
        if (maxTarget_ == 0) revert InvalidTarget();
        MAX_TARGET = maxTarget_;

        if (c.epochStart % EPOCH_LENGTH != 0) revert InvalidChainLength();
        if (c.target == 0 || c.target > maxTarget_) revert InvalidTarget();
        // advanceTip compares each header's nBits with the encoding of the stored target, so it must be canonical.
        if (c.target != _bitsToTarget(_targetToCompact(c.target))) revert InvalidTarget();
        // bytes32(0) is the walk sentinel, and zero work marks an unknown block.
        if (c.hash == bytes32(0) || c.work == 0) revert InvalidAnchor();
        // Inside the epoch, and not its last block, so the first retarget is computed from a submitted header.
        if (c.height == 0 || c.height < c.epochStart || c.height >= c.epochStart + EPOCH_LENGTH - 1) {
            revert InvalidChainLength();
        }
        if (c.epochStartTimestamp == 0 || c.epochStartTimestamp > type(uint32).max) revert InvalidTimestamp();
        if (c.timestamp < c.epochStartTimestamp) revert InvalidTimestamp();
        // A checkpoint that is its epoch's first block is the block whose time the epoch starts at.
        if (c.height == c.epochStart && c.timestamp != c.epochStartTimestamp) revert InvalidTimestamp();
        if (ancestorHashes.length != 10 || ancestorTimestamps.length != 10) {
            revert InvalidChainLength();
        }

        uint256 epoch = c.epochStart / EPOCH_LENGTH;
        genesisEpoch = epoch;

        tip = c.hash;
        anchorTip = c.hash;
        tipHeight = c.height;
        tipWork = c.work;
        blockRecord[c.hash] =
            _record(c.work, c.height, c.timestamp, _targetToCompact(c.target), uint32(c.epochStartTimestamp));
        blockJump[c.hash] = c.hash;
        // Record 0 sits one height below the checkpoint, so every canonical height has a record below it.
        tipChanges[0] = TipChange(uint128(c.height - 1), uint128(block.number));
        tipChangeCount = 1;
        // The relay counts as fed for MAX_CREDIT from deployment.
        fedUntil = uint64(block.timestamp + MAX_CREDIT);

        // Ancestors carry only (parent, timestamp): no work or height, so they are never a fork-choice input.
        bytes32 child = c.hash;
        for (uint256 i; i < ancestorHashes.length; ++i) {
            bytes32 h = ancestorHashes[i];
            uint32 t = ancestorTimestamps[i];
            if (h == bytes32(0) || h == c.hash || t == 0) revert InvalidTimestamp();
            blockParent[child] = h;
            blockRecord[h].timestamp = t;
            child = h;
        }
        emit Genesis(epoch, c.target, c.hash);
    }

    // ──────────────────── Tip advancement ────────────────────

    /// @notice Stores consecutive 80-byte headers, oldest first, the first extending a stored block, and makes the last one the tip
    ///         if the chain then has more cumulative work than the tip. Anyone may call it.
    /// @dev    A header that fails a check reverts the whole call. A valid chain with no more work than the tip is stored all the
    ///         same, and can become the tip when a later call extends it past the tip's work. A change of tip is dated for
    ///         `canonicalSince` and credits the relay as fed.
    function advanceTip(bytes calldata headers) external {
        uint256 n = headers.length / 80;
        if (n == 0 || headers.length % 80 != 0) revert InvalidChainLength();

        bytes32 prevHash;
        uint256 cumWork;
        uint256 height;
        bytes32 base;

        for (uint256 i; i < n; ++i) {
            bytes memory h = bytes(headers[i * 80:(i + 1) * 80]);
            bytes32 bh = _dsha256(h);
            (bytes32 prev,, uint32 ts, uint32 bits) = _parseHeader(h);
            BlockRecord memory parent = blockRecord[prev];

            if (i == 0) {
                // First header must extend a known block.
                if (parent.work == 0 && prev != tip) revert UnknownParent();
                cumWork = prev == tip ? tipWork : parent.work;
                height = prev == tip ? tipHeight : parent.height;
                prevHash = prev;
                base = prev;
            } else {
                if (prev != prevHash) revert InvalidHeaderChain();
            }

            ++height;
            {
                // The target comes from this block's own branch: its parent's inside an epoch, and at an epoch's first block
                // (height % EPOCH_LENGTH == 0) the retarget of the epoch that `prev` ends, whose first-block timestamp is
                // the `epochStartTs` of `prev`. A fork's boundary block therefore gets the fork's target, not the tip's.
                uint256 parentTarget = _targetOf(parent.bits);
                if (parentTarget == 0) revert UnknownEpoch();
                uint256 expectedTarget = height % EPOCH_LENGTH == 0
                    ? _retargetTarget(parentTarget, parent.epochStartTs, parent.timestamp)
                    : parentTarget;

                // `nBits` must be exactly the compact encoding of the expected target, not just any encoding that decodes to it:
                // Bitcoin refuses a header whose nBits differs from the one it computes (bad-diffbits). expectedTarget is canonical
                // (the constructor checks the checkpoint's, a retarget round-trips through the encoding, the rest is inherited), so
                // equal nBits also means the decoded target is expectedTarget.
                if (bits != _targetToCompact(expectedTarget)) revert InvalidPoW();
                _verifyPow(bh, expectedTarget);

                // Timestamps. The header time is at most 7200 seconds (two hours, Bitcoin Core's MAX_FUTURE_BLOCK_TIME) past
                // `block.timestamp`, and above the median time past of `prev` and the 10 blocks below it. It need not exceed its
                // parent's time: a valid block can carry an earlier one.
                if (ts > block.timestamp + 7200) revert InvalidTimestamp();
                {
                    uint32 mtp = _medianTimePast(prev);
                    if (mtp != 0 && ts <= mtp) revert InvalidTimestamp();
                }

                cumWork += _workFromTarget(expectedTarget);
            }
            prevHash = bh;

            // Store block metadata for fork resolution. `bits` is the encoding of expectedTarget (checked above): the
            // per-branch target this block was mined at (inherited or derived).
            // Branch-local epoch-start ts: a block that opens a new epoch records its own timestamp; every other
            // block inherits its parent's. This is the value a later boundary crossing on this branch reads.
            blockParent[bh] = prev;
            blockJump[bh] = _jumpFor(prev);
            blockRecord[bh] = _record(cumWork, height, ts, bits, height % EPOCH_LENGTH == 0 ? ts : parent.epochStartTs);
        }

        // Heaviest-chain rule: the tip moves only to a chain with more work, so a tie keeps the current tip.
        if (cumWork > tipWork) {
            // Heights up to the fork point keep their canonical block; every height above it gets a new one in this call.
            _noteFeeding(height > tipHeight ? height - tipHeight : 0, _medianTimePast(prevHash));
            _recordTipChange(base == tip ? tipHeight : blockRecord[_forkPoint(tip, prevHash)].height);
            tip = prevHash;
            tipHeight = height;
            tipWork = cumWork;
            emit TipAdvanced(prevHash, height, cumWork);
        }
    }

    // ──────────────────── Canonical history ────────────────────

    /// @notice The Ethereum block number since which `blockHash` has been continuously on the canonical chain (the tip
    ///         or one of its ancestors, down to the checkpoint), or 0 if it is not on the canonical chain now.
    /// @dev    A block that left the canonical chain and came back reports the Ethereum block of its return. Tip changes
    ///         are tracked at Ethereum-block granularity: a change inside block N reports N. A block made canonical during
    ///         a quarantine reports the quarantine's end, which may still be in the future.
    function canonicalSince(bytes32 blockHash) external view returns (uint256) {
        if (blockRecord[blockHash].work == 0) return 0;
        uint256 height = blockRecord[blockHash].height;
        if (height > tipHeight || _ancestorAt(tip, height) != blockHash) return 0;
        // The last record with forkHeight < height. Record 0 sits below the checkpoint, so one always exists.
        return tipChanges[_firstTipChangeAtOrAbove(height) - 1].ethBlock;
    }

    /// The index of the first record whose fork height is at or above `height`, or `tipChangeCount` if there is none. Fork heights
    /// strictly increase, so this is a binary search.
    function _firstTipChangeAtOrAbove(uint256 height) internal view returns (uint256 lo) {
        uint256 hi = tipChangeCount;
        if (tipChanges[hi - 1].forkHeight < height) return hi;
        --hi;
        while (lo < hi) {
            uint256 mid = (lo + hi) >> 1;
            if (tipChanges[mid].forkHeight < height) lo = mid + 1;
            else hi = mid;
        }
    }

    /// Counts the `gained` blocks the tip rose by as fed time: each is worth BLOCK_CREDIT, up to MAX_CREDIT ahead of now, and only
    /// when the new tip is near Bitcoin's present (`mtp`, the median time past of the 11 blocks that end at it, is within
    /// FRESH_WINDOW of now): a tip that rises on old blocks, however real, earns nothing, so a relay that has fallen behind cannot
    /// be kept counted as fed by handing it the past one block at a time. If the fed time had already run out, a quarantine of
    /// QUARANTINE_BLOCKS Ethereum blocks starts first (one still running is extended) and the relay counts as fed for MAX_CREDIT
    /// from now, as at deployment, so that an ordinary gap between Bitcoin blocks right after a recovery does not start another
    /// quarantine, and a relay catching up through old blocks has that long to reach the present before the next one starts.
    function _noteFeeding(uint256 gained, uint256 mtp) internal {
        uint256 fed = fedUntil;
        if (block.timestamp > fed) {
            quarantineEnd = uint64(block.number + QUARANTINE_BLOCKS);
            fed = block.timestamp + MAX_CREDIT;
        }
        if (mtp + FRESH_WINDOW >= block.timestamp) fed += gained * BLOCK_CREDIT;
        uint256 most = block.timestamp + MAX_CREDIT;
        fedUntil = uint64(fed < most ? fed : most);
    }

    /// Dates every height above `forkHeight` to this Ethereum block, or to the end of the quarantine while one runs. The new record
    /// replaces every record at or above `forkHeight`, and merges into the one below it when that has the same date. A fork height
    /// is never below the checkpoint's, so record 0 stays.
    function _recordTipChange(uint256 forkHeight) internal {
        uint256 i = _firstTipChangeAtOrAbove(forkHeight);
        uint256 since = quarantineEnd;
        if (since < block.number) since = block.number;
        // A record with this same date and a lower fork height already covers these heights.
        if (i != 0 && tipChanges[i - 1].ethBlock == since) {
            tipChangeCount = i;
            return;
        }
        tipChanges[i] = TipChange(uint128(forkHeight), uint128(since));
        tipChangeCount = i + 1;
    }

    /// Jump pointer for a child of `parent`: when the parent's last two jumps span equal distances the child jumps over
    /// both, otherwise it jumps to the parent.
    function _jumpFor(bytes32 parent) internal view returns (bytes32) {
        bytes32 j = blockJump[parent];
        bytes32 jj = blockJump[j];
        uint256 hj = blockRecord[j].height;
        return blockRecord[parent].height - hj == hj - blockRecord[jj].height ? jj : parent;
    }

    /// @notice The block at `height` on the chain that ends at `blockHash`: its ancestor there, or `blockHash` itself at its own
    ///         height. Zero if the relay holds no height for `blockHash`, or `height` is above it or below the checkpoint's. Found
    ///         through the jump pointers, in a number of steps that grows with the logarithm of the distance.
    function ancestorAt(bytes32 blockHash, uint256 height) external view returns (bytes32) {
        uint256 cur = blockRecord[blockHash].height;
        if (cur == 0 || height > cur) return bytes32(0);
        while (cur > height) {
            bytes32 j = blockJump[blockHash];
            // only the checkpoint jumps to itself, and nothing below it has a height
            if (j == blockHash) return bytes32(0);
            uint256 hj = blockRecord[j].height;
            if (hj >= height) {
                (blockHash, cur) = (j, hj);
            } else {
                blockHash = blockParent[blockHash];
                --cur;
            }
        }
        return blockHash;
    }

    /// The ancestor of `h` at `height`, for checkpoint height <= `height` <= height of `h`.
    function _ancestorAt(bytes32 h, uint256 height) internal view returns (bytes32) {
        uint256 cur = blockRecord[h].height;
        while (cur > height) {
            bytes32 j = blockJump[h];
            uint256 hj = blockRecord[j].height;
            if (hj >= height) {
                (h, cur) = (j, hj);
            } else {
                h = blockParent[h];
                --cur;
            }
        }
        return h;
    }

    /// The deepest common ancestor of two stored blocks. Jump heights depend on height alone, so two blocks at one
    /// height jump to one height.
    function _forkPoint(bytes32 a, bytes32 b) internal view returns (bytes32) {
        uint256 ha = blockRecord[a].height;
        uint256 hb = blockRecord[b].height;
        if (ha > hb) a = _ancestorAt(a, hb);
        else if (hb > ha) b = _ancestorAt(b, ha);
        while (a != b) {
            bytes32 ja = blockJump[a];
            bytes32 jb = blockJump[b];
            if (ja != jb) (a, b) = (ja, jb);
            else (a, b) = (blockParent[a], blockParent[b]);
        }
        return a;
    }

    // ──────────────────── Proof Verification ────────────────────

    /// @notice Checks that `headers` (80 bytes each) are consecutive blocks of the canonical chain, the first at height
    ///         `blockHeight_`, and returns the first one's merkle root. The run holds at least `1 + confirmations` headers, so the
    ///         first block has at least `confirmations` canonical blocks above it. The run may end anywhere on the canonical chain,
    ///         at the tip or any depth below it: a block is shown with the same few headers however long ago it was mined.
    ///         Reverts if a header is not a block the relay stored, if the headers do not link, or if the run's last block is
    ///         not the canonical block at its height.
    function verifyBlock(bytes calldata headers, uint256 blockHeight_, uint256 confirmations)
        external
        view
        virtual
        returns (bytes32 merkleRoot)
    {
        uint256 n = headers.length / 80;
        if (headers.length % 80 != 0 || n < 1 + confirmations) revert InvalidChainLength();

        bytes32 prevHash;
        for (uint256 i; i < n; ++i) {
            bytes memory h = bytes(headers[i * 80:(i + 1) * 80]);
            bytes32 bh = _dsha256(h);
            (bytes32 prev, bytes32 mr,, uint32 bits) = _parseHeader(h);

            if (i > 0 && prev != prevHash) revert InvalidHeaderChain();

            // Every header must be a block the relay stored: its record holds the target it was mined at, which is 0 for a hash
            // the relay has not stored. The header's nBits and proof of work are checked against that target; `_anchorChain`
            // below ties the run to the canonical chain.
            uint256 expectedTarget = _targetOf(blockRecord[bh].bits);
            if (expectedTarget == 0) revert UnknownEpoch();
            if (bits != _targetToCompact(expectedTarget)) revert InvalidPoW();
            if (_reverseU256(uint256(bh)) > expectedTarget) revert InvalidPoW();

            if (i == 0) merkleRoot = mr;
            prevHash = bh;
        }

        _anchorChain(blockHeight_ + n - 1, prevHash);
    }

    /// @dev A header run anchors if `lastHash` is the canonical block at `endHeight`: the tip's ancestor at that height, found
    ///      through the jump pointers, in a number of steps that grows with the logarithm of the distance to the tip. A side
    ///      chain's block does not anchor, and neither does a run given under a height that is not its own. `verifyBlock` has
    ///      already shown that `lastHash` is a stored block, so its height is at or above the checkpoint's.
    function _anchorChain(uint256 endHeight, bytes32 lastHash) internal view {
        if (blockRecord[lastHash].height != endHeight || endHeight > tipHeight) revert ChainNotAnchored();
        if (_ancestorAt(tip, endHeight) != lastHash) revert ChainNotAnchored();
    }

    // ──────────────────── Internal ────────────────────

    /// Splits an 80-byte header: its parent hash (bytes 4..35) and merkle root (36..67) in internal byte order, as stored, and its
    /// timestamp (68..71) and `nBits` (72..75), read little-endian. The version and the nonce are not read.
    function _parseHeader(bytes memory raw)
        internal
        pure
        returns (bytes32 prevBlock, bytes32 merkleRoot, uint32 ts, uint32 bits)
    {
        assembly ("memory-safe") {
            let ptr := add(raw, 32)
            prevBlock := mload(add(ptr, 4))
            merkleRoot := mload(add(ptr, 36))
            // One in-bounds word covers header bytes [44,76) — both the timestamp (68..71) and the compact
            // target (72..75) — so the reads stay inside the 80-byte header's allocation (memory-safe).
            let w := mload(add(ptr, 44))
            ts := or(or(byte(24, w), shl(8, byte(25, w))), or(shl(16, byte(26, w)), shl(24, byte(27, w))))
            bits := or(or(byte(28, w), shl(8, byte(29, w))), or(shl(16, byte(30, w)), shl(24, byte(31, w))))
        }
    }

    /// @dev Reverts `InvalidPoW` unless the block hash, read as a little-endian number, is at most `target`. `BitcoinHeaderRelay`
    ///      overrides it without `virtual`, so a deployed `BitcoinHeaderRelay` always enforces it.
    function _verifyPow(bytes32 bh, uint256 target) internal view virtual {
        if (_reverseU256(uint256(bh)) > target) revert InvalidPoW();
    }

    /// The target `bits` encodes, like Bitcoin's SetCompact. Reverts `InvalidTarget` for a set sign bit, a zero mantissa, or a
    /// target that is zero or above `MAX_TARGET`, and `InvalidPoW` for an exponent above 32, whose shifted mantissa could pass
    /// 256 bits.
    function _bitsToTarget(uint32 bits) internal view virtual returns (uint256) {
        if (bits & 0x00800000 != 0) revert InvalidTarget();
        uint256 exp = bits >> 24;
        uint256 mantissa = bits & 0x7fffff;
        if (mantissa == 0) revert InvalidTarget();
        uint256 target;
        if (exp <= 3) {
            target = mantissa >> (8 * (3 - exp));
        } else {
            if (exp > 32) revert InvalidPoW();
            target = mantissa << (8 * (exp - 3));
        }
        if (target == 0 || target > MAX_TARGET) revert InvalidTarget();
        return target;
    }

    /// @dev The target of the epoch after one whose first block has time `firstTs` and whose last block has time `lastTs`, by
    ///      Bitcoin's rule: `oldTarget * timespan / TARGET_TIMESPAN`, with the timespan limited to
    ///      [TARGET_TIMESPAN / 4, TARGET_TIMESPAN * 4], the result capped at MAX_TARGET and then cut to the precision `nBits`
    ///      holds. The timespan is `lastTs - firstTs`, which covers 2015 block intervals while TARGET_TIMESPAN is the time of
    ///      2016, as in Bitcoin. A `lastTs` before `firstTs` is a timespan of 0 here, which the lower limit raises to a quarter,
    ///      the value Bitcoin reaches with its signed timespan.
    function _retargetTarget(uint256 oldTarget, uint256 firstTs, uint256 lastTs) internal view returns (uint256) {
        uint256 elapsed = lastTs > firstTs ? lastTs - firstTs : 0;
        if (elapsed < TARGET_TIMESPAN / 4) elapsed = TARGET_TIMESPAN / 4;
        if (elapsed > TARGET_TIMESPAN * 4) elapsed = TARGET_TIMESPAN * 4;
        uint256 rawTarget = (oldTarget * elapsed) / TARGET_TIMESPAN;
        if (rawTarget > MAX_TARGET) rawTarget = MAX_TARGET;
        // Compact-encode then re-expand to match Bitcoin's precision truncation.
        return _bitsToTarget(_targetToCompact(rawTarget));
    }

    /// @dev Encodes a target as `nBits`, like Bitcoin's GetCompact: a byte length in the top byte and a 23-bit mantissa below it
    ///      (the target's leading bytes, with the sign bit kept clear). It cuts a retarget result to the precision a header
    ///      carries, and is the encoding `advanceTip` and `verifyBlock` compare a header's `nBits` with.
    function _targetToCompact(uint256 target) internal pure returns (uint32) {
        if (target == 0) return 0;
        // size: the number of bytes the target takes.
        uint256 size;
        uint256 t = target;
        while (t > 0) {
            ++size;
            t >>= 8;
        }
        // Extract 3-byte mantissa from the top.
        uint256 mantissa;
        if (size <= 3) {
            mantissa = target << (8 * (3 - size));
        } else {
            mantissa = target >> (8 * (size - 3));
        }
        // If the high bit of the mantissa is set, shift right to avoid sign confusion.
        if (mantissa & 0x800000 != 0) {
            mantissa >>= 8;
            ++size;
        }
        return uint32((size << 24) | (mantissa & 0x7fffff));
    }

    /// The work of a block at `target`: the expected number of hashes to meet it, 2^256 / (target + 1), computed the way Bitcoin
    /// Core's GetBlockProof does. A zero target would overflow it and gives the maximum instead.
    function _workFromTarget(uint256 target) internal pure returns (uint256) {
        if (target == 0) return type(uint256).max;
        return (~target / (target + 1)) + 1;
    }

    /// Reverses the 32 bytes of `v`. A block hash is compared with the target as a little-endian number, while `sha256` returns
    /// its bytes most significant first.
    function _reverseU256(uint256 v) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := byte(0, v)
            r := or(r, shl(8, byte(1, v)))
            r := or(r, shl(16, byte(2, v)))
            r := or(r, shl(24, byte(3, v)))
            r := or(r, shl(32, byte(4, v)))
            r := or(r, shl(40, byte(5, v)))
            r := or(r, shl(48, byte(6, v)))
            r := or(r, shl(56, byte(7, v)))
            r := or(r, shl(64, byte(8, v)))
            r := or(r, shl(72, byte(9, v)))
            r := or(r, shl(80, byte(10, v)))
            r := or(r, shl(88, byte(11, v)))
            r := or(r, shl(96, byte(12, v)))
            r := or(r, shl(104, byte(13, v)))
            r := or(r, shl(112, byte(14, v)))
            r := or(r, shl(120, byte(15, v)))
            r := or(r, shl(128, byte(16, v)))
            r := or(r, shl(136, byte(17, v)))
            r := or(r, shl(144, byte(18, v)))
            r := or(r, shl(152, byte(19, v)))
            r := or(r, shl(160, byte(20, v)))
            r := or(r, shl(168, byte(21, v)))
            r := or(r, shl(176, byte(22, v)))
            r := or(r, shl(184, byte(23, v)))
            r := or(r, shl(192, byte(24, v)))
            r := or(r, shl(200, byte(25, v)))
            r := or(r, shl(208, byte(26, v)))
            r := or(r, shl(216, byte(27, v)))
            r := or(r, shl(224, byte(28, v)))
            r := or(r, shl(232, byte(29, v)))
            r := or(r, shl(240, byte(30, v)))
            r := or(r, shl(248, byte(31, v)))
        }
    }

    /// Bitcoin's double SHA-256 of `d`: the block hash of an 80-byte header, in internal byte order.
    function _dsha256(bytes memory d) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(sha256(d)));
    }

    /// @dev Bitcoin's median time past of the 11 blocks that end at `parent`: its timestamp and those of the 10 blocks below it,
    ///      found by walking `blockParent`. The constructor stores the checkpoint's 10 ancestors, so the window is full for every
    ///      block the relay accepts. Headers of the same `advanceTip` call are already stored, so the window runs on from them
    ///      into the stored chain.
    function _medianTimePast(bytes32 parent) internal view returns (uint32) {
        uint32[11] memory window;
        uint256 count;
        bytes32 cur = parent;
        while (count < 11 && cur != bytes32(0)) {
            uint32 t = blockRecord[cur].timestamp;
            if (t == 0) break;
            window[count++] = t;
            cur = blockParent[cur];
        }
        if (count == 0) return 0;
        // Insertion sort window[0..count); count <= 11.
        for (uint256 i = 1; i < count; ++i) {
            uint32 key = window[i];
            uint256 j = i;
            while (j > 0 && window[j - 1] > key) {
                window[j] = window[j - 1];
                --j;
            }
            window[j] = key;
        }
        return window[count / 2];
    }
}

/// @title BitcoinHeaderRelay
/// @notice The relay as deployed: `BitcoinHeaderRelayBase` with the proof-of-work check and the `nBits` decode sealed (overridden
///         without `virtual`), so a contract verified as `BitcoinHeaderRelay` always enforces them, under the proof-of-work limit
///         it was constructed with (`MAX_TARGET`).
///         `verifyBlock` is virtual on the base: a consumer should be deployed against this exact contract, not a subclass.
contract BitcoinHeaderRelay is BitcoinHeaderRelayBase {
    /// The base's constructor, with the same arguments.
    constructor(
        uint256 maxTarget_,
        Checkpoint memory c,
        bytes32[] memory ancestorHashes,
        uint32[] memory ancestorTimestamps
    ) BitcoinHeaderRelayBase(maxTarget_, c, ancestorHashes, ancestorTimestamps) {}

    function _verifyPow(bytes32 bh, uint256 target) internal view override {
        super._verifyPow(bh, target);
    }

    function _bitsToTarget(uint32 bits) internal view override returns (uint256) {
        return super._bitsToTarget(bits);
    }
}
