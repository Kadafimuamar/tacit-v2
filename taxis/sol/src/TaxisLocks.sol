// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// The Bitcoin header chain the locks are checked against. Anyone extends it; it follows the chain with the most work.
interface IBitcoinHeaderRelay {
    /// Extends the chain with consecutive 80-byte headers, each checked for proof of work and difficulty.
    function advanceTip(bytes calldata headers) external;
    /// The merkle root of the block in `headers[0:80]`. Reverts unless `headers` are consecutive blocks of the relay's
    /// chain, the first at `height`, with at least `confirmations` after it. The last may be the tip or any block
    /// below it.
    function verifyBlock(bytes calldata headers, uint256 height, uint256 confirmations) external view returns (bytes32);
    /// the height of the relay's tip
    function tipHeight() external view returns (uint256);
    /// the hash of the relay's tip
    function tip() external view returns (bytes32);
    /// the timestamp in the header of a stored block
    function blockTimestamp(bytes32 blockHash) external view returns (uint32);
    /// the Ethereum block number since which `blockHash` (internal byte order) has been on the relay's chain without
    /// interruption; zero if it is not on the relay's chain now. A block the chain left and came back to counts from
    /// its return. The number can be a future block: the relay dates blocks it took in after it fell behind to the end
    /// of a quarantine. The answer has the grain of an Ethereum block: a caller that means "unchanged since I looked"
    /// keeps the value it read and compares for equality
    function canonicalSince(bytes32 blockHash) external view returns (uint256);
}

/// @title TaxisLocks
/// @notice Reservations of Taxis locks, and the check that a Bitcoin payment reached one. A lock is a taproot output
/// whose private key is witness-encrypted, and it is named here by its output key. A lock is reserved once, and the
/// reservation never lapses: if it did, the next account could pay a little, claim, and take what the first one paid.
///
/// A payment is shown with a proof that its transaction is in a block of the relay's chain, deep enough and waited for
/// (below), and that one of its outputs pays the lock. The relay proves inclusion in a block, not that the output is
/// still unspent.
///
/// With a `RESERVER`, only that account reserves a lock and shows payments to it (`show`, `unshow`): `TaxisPool` and
/// `TaxisWeGate` name themselves and refuse a locks contract that names another (`BadLocks`). `show` takes each payment
/// (txid and output) once until `RESERVER` releases it, and reads the account the payment is for from an OP_RETURN in
/// the same transaction; a lock mints once in either contract.
///
/// With no `RESERVER`, anyone may reserve any lock, so a lock can be taken before its maker's intended payer gets to
/// it, and the account that reserved a lock holds its claim by showing a payment with `claim`. Whoever burns a lock's
/// claim is to get the lock's key, and with it everything ever paid to the lock: `burn` records the Bitcoin key the
/// lock is then to be opened for. `sats` and `deposit` record what was shown, once. A pool or a gate never calls
/// `claim`, `transfer` or `burn`.
///
/// How deep a payment must be, and for how long, are fixed at deploy:
/// - `CONFIRMATIONS` blocks must sit on top of the payment's block.
/// - The `CONFIRMATIONS`-th of them must have been on the relay's chain without interruption for the last `DELAY`
///   Ethereum blocks, as the relay itself records (`canonicalSince`). So a claim cannot bring a payment's block and its
///   confirmations at once, a branch made up for one claim has `DELAY` blocks in which anyone can move the relay back
///   onto Bitcoin's heavier chain, and a branch the relay left waits afresh if the relay returns to it. Nothing has to
///   be called here for that. A `DELAY` of zero skips this wait, and does not need a relay with `canonicalSince`.
/// - `RESERVER`, if not zero, is the one account that may reserve: a pool names itself, so that nobody can take a
///   lock's key on this contract before the pool lists it.
///
/// @dev A call carries the header of the payment's block and of the `CONFIRMATIONS` blocks on it, however old the
/// payment is.
contract TaxisLocks {
    struct Lock {
        address holder; // of the claim; zero before the claim and after the burn
        uint64 sats; // value of the output that was shown
        address reserver; // the one account that can claim
        bytes32 deposit; // the shown payment's txid in internal byte order; nonzero once claimed
        bytes32 redeemKey; // x-only key named by the burn; written once
    }

    /// the first six bytes of the data of a payment's OP_RETURN: `TXMINT` (hex 54584d494e54)
    bytes6 internal constant MINT_TAG = "TXMINT";

    /// the least depth a deploy on Ethereum takes
    uint256 public constant MAINNET_CONFIRMATIONS = 6;
    /// the least wait, in Ethereum blocks (about an hour), that a deploy on Ethereum takes: time for anyone to move the
    /// relay back onto Bitcoin's heavier chain before a payment on a made-up branch can be claimed
    uint256 public constant MAINNET_MIN_DELAY = 300;
    /// the most `CONFIRMATIONS` a deploy takes (the pool's `MAX_MINT_CONFIRMATIONS`, about three days of Bitcoin blocks)
    uint256 public constant MAX_CONFIRMATIONS = 432;
    /// the longest `DELAY` a deploy takes, in Ethereum blocks (about seven days)
    uint256 public constant MAX_DELAY = 50_400;

    /// blocks on top of the payment's block
    uint256 public immutable CONFIRMATIONS;
    /// Ethereum blocks that the `CONFIRMATIONS`-th block on top of a payment must have been on the relay's chain before
    /// its claim
    uint256 public immutable DELAY;
    /// the one account that may reserve, or zero for any
    address public immutable RESERVER;
    /// the first two bytes of the output script a payment must pay, before the lock's 32-byte name: `OP_1 PUSH32`
    /// (0x5120, a taproot output key)
    bytes2 public constant PROGRAM = 0x5120;

    IBitcoinHeaderRelay public immutable relay;

    /// Slot 0. A lock's record starts at keccak256(abi.encode(outputKey, uint256(0))), and `redeemKey` is the word at
    /// that start plus 3. The gate program does not read this field: it reads `redeemKeyOf` of the pool or the gate.
    mapping(bytes32 outputKey => Lock) public locks;
    /// the payments `show` has taken and not released, by `keccak256(abi.encode(txid, vout))`
    mapping(bytes32 paymentId => bool) public shown;

    /// what a maker puts out about a lock (see `publish`)
    event Published(bytes32 indexed outputKey, address indexed maker, bytes header, bytes shares, string uri);
    /// `by` took the lock
    event Reserved(bytes32 indexed outputKey, address indexed by);
    /// `holder` showed the payment `txid`, in the block at `height`, that paid `sats` to the lock, and holds the claim
    event Claimed(bytes32 indexed outputKey, address indexed holder, uint64 sats, bytes32 txid, uint256 height);
    /// the claim moved from `from` to `to`
    event Transferred(bytes32 indexed outputKey, address indexed from, address indexed to);
    /// `holder` gave up the claim and named `redeemKey`; `sats` is the value that was shown
    event Burned(bytes32 indexed outputKey, address indexed holder, bytes32 redeemKey, uint64 sats);

    /// the lock is already reserved
    error Taken();
    /// the caller is not the account this call is for: `RESERVER`, or the lock's reserver
    error NotReserver();
    /// the lock already has a claim
    error AlreadyClaimed();
    /// the caller does not hold the claim
    error NotHolder();
    /// the proof does not reach the block's merkle root, or the index is past the depth of the path
    error NotInBlock();
    /// the output does not pay `PROGRAM ‖ outputKey`, or `vout` is past the outputs
    error NotPaid();
    /// not a transaction this contract reads: 64 bytes or less, the block's first, in witness form or with a 9-byte
    /// CompactSize; or the coinbase in the proof is not a coinbase
    error BadTx();
    /// a zero relay, confirmations, account or key
    error Zero();
    /// a mainnet deploy below `MAINNET_CONFIRMATIONS` or `MAINNET_MIN_DELAY`
    error Shallow();
    /// a deploy above `MAX_CONFIRMATIONS` or `MAX_DELAY`
    error TooDeep();
    /// the block `CONFIRMATIONS` above the payment's has not been on the relay's chain for `DELAY` Ethereum blocks
    error TooSoon();
    /// the transaction has no mint memo this contract accepts
    error NoMint();
    /// the payment was shown and not released
    error AlreadyShown();

    /// `reserver_` is the one account that may reserve, or zero for any. `confirmations_` is at most `MAX_CONFIRMATIONS`
    /// and `delay_` at most `MAX_DELAY`. On Ethereum mainnet `confirmations_` must be at least `MAINNET_CONFIRMATIONS`
    /// and `delay_` at least `MAINNET_MIN_DELAY`; elsewhere a `delay_` of zero skips the wait, and any other `delay_`
    /// needs a relay with `canonicalSince`.
    constructor(IBitcoinHeaderRelay relay_, uint256 confirmations_, uint256 delay_, address reserver_) {
        if (confirmations_ == 0 || address(relay_) == address(0)) revert Zero();
        if (confirmations_ > MAX_CONFIRMATIONS || delay_ > MAX_DELAY) revert TooDeep();
        if (block.chainid == 1 && (confirmations_ < MAINNET_CONFIRMATIONS || delay_ < MAINNET_MIN_DELAY)) revert Shallow();
        // a relay without `canonicalSince` could never pass a payment: refused here
        if (delay_ != 0) relay_.canonicalSince(bytes32(0));
        relay = relay_;
        CONFIRMATIONS = confirmations_;
        DELAY = delay_;
        RESERVER = reserver_;
    }

    /// The 16 bytes a payment's OP_RETURN carries after the tag: they name this chain and the account that reserves here
    /// (the pool or the gate), so a payment is one pool's on one chain. They are the first 16 bytes of
    /// `sha256("tacit-taxis/mint" ‖ chain id as 8 bytes, big-endian ‖ RESERVER as 20 bytes)`. A payment without the exact
    /// domain mints nothing (`NoMint`), so the wallet that builds a payment derives the domain the same way and compares
    /// it with this call before it pays.
    function mintDomain() public view returns (bytes16) {
        return bytes16(sha256(abi.encodePacked("tacit-taxis/mint", uint64(block.chainid), RESERVER)));
    }

    /// What a maker puts out about a lock: the encrypted share's header, the share's point and proof of possession, and
    /// where the ciphertext is. Anyone can send this for any lock, and nothing is checked or stored: readers check that
    /// the shares are signed and add up to the lock's key.
    function publish(bytes32 outputKey, bytes calldata header, bytes calldata shares, string calldata uri) external {
        emit Published(outputKey, msg.sender, header, shares, uri);
    }

    /// Take the lock for the caller, once and for good: a reservation never lapses. With a `RESERVER`, only that account
    /// may call.
    function reserve(bytes32 outputKey) external {
        if (RESERVER != address(0) && msg.sender != RESERVER) revert NotReserver();
        Lock storage l = locks[outputKey];
        if (l.reserver != address(0)) revert Taken();
        l.reserver = msg.sender;
        emit Reserved(outputKey, msg.sender);
    }

    /// Show a payment to a lock the caller reserved, and hold its claim. The standalone path: with a `RESERVER` the
    /// reserver is a pool or a gate, and neither calls this.
    /// @param outputKey of the lock
    /// @param newHeaders headers to extend the relay with first, or empty
    /// @param headers the payment's block and at least `CONFIRMATIONS` blocks on it, all on the relay's chain. The
    /// `CONFIRMATIONS`-th block after the payment's must have been on the relay's chain for the last `DELAY` Ethereum
    /// blocks.
    /// @param height of the payment's block
    /// @param rawTx the payment without witness data
    /// @param proof `abi.encode(bytes32[] path, bytes coinbase, bytes32[] coinbasePath)`: the merkle path from the txid, the
    /// block's coinbase without witness data, and the merkle path from the coinbase's txid (internal byte order)
    /// @param index of the payment in its block
    /// @param vout the output that pays the lock
    function claim(
        bytes32 outputKey,
        bytes calldata newHeaders,
        bytes calldata headers,
        uint256 height,
        bytes calldata rawTx,
        bytes calldata proof,
        uint256 index,
        uint256 vout
    ) external {
        Lock storage l = locks[outputKey];
        if (l.reserver != msg.sender) revert NotReserver();
        if (l.deposit != 0) revert AlreadyClaimed();
        bytes32 txid = _verified(newHeaders, headers, height, rawTx, proof, index);
        uint64 sats = _paid(rawTx, vout, outputKey);

        l.holder = msg.sender;
        l.sats = sats;
        l.deposit = txid;
        emit Claimed(outputKey, msg.sender, sats, txid, height);
    }

    /// Show a payment to a lock the caller reserved. The payment must carry, in the same transaction, one OP_RETURN
    /// naming who it is for. Only `RESERVER` (a pool or a gate) may call, and each payment (txid and output) is shown
    /// once unless `RESERVER` releases it (`unshow`). Nothing else is recorded here: the caller keeps what becomes of
    /// each payment.
    /// The arguments are those of `claim`.
    /// @return paymentId `keccak256(abi.encode(txid, vout))`
    /// @return sats the value of output `vout`
    /// @return to the 20 bytes after the tag and `mintDomain()` in the transaction's OP_RETURN
    /// @return ref the optional 32 bytes after them, or zero
    /// @return blockHash the hash of the payment's block, the first of `headers`, in internal byte order
    function show(
        bytes32 outputKey,
        bytes calldata newHeaders,
        bytes calldata headers,
        uint256 height,
        bytes calldata rawTx,
        bytes calldata proof,
        uint256 index,
        uint256 vout
    ) external returns (bytes32 paymentId, uint64 sats, address to, bytes32 ref, bytes32 blockHash) {
        if (RESERVER == address(0) || msg.sender != RESERVER || locks[outputKey].reserver != msg.sender) {
            revert NotReserver();
        }
        bytes32 txid = _verified(newHeaders, headers, height, rawTx, proof, index);
        blockHash = _hash(headers[:80]);
        sats = _paid(rawTx, vout, outputKey);
        (to, ref) = _memo(rawTx);
        paymentId = keccak256(abi.encode(txid, vout));
        if (shown[paymentId]) revert AlreadyShown();
        shown[paymentId] = true;
    }

    /// Release a payment `show` took, so that it can be shown again. Only `RESERVER`: a pool calls this for a payment
    /// that can no longer mint from that showing.
    function unshow(bytes32 paymentId) external {
        if (RESERVER == address(0) || msg.sender != RESERVER) revert NotReserver();
        shown[paymentId] = false;
    }

    /// the transaction `rawTx` is in a block on the relay's chain, deep enough and waited for: its txid
    function _verified(
        bytes calldata newHeaders,
        bytes calldata headers,
        uint256 height,
        bytes calldata rawTx,
        bytes calldata proof,
        uint256 index
    ) private returns (bytes32 txid) {
        if (newHeaders.length != 0) relay.advanceTip(newHeaders);
        bytes32 root = relay.verifyBlock(headers, height, CONFIRMATIONS);
        if (DELAY != 0) {
            uint256 since = relay.canonicalSince(_hash(headers[CONFIRMATIONS * 80:(CONFIRMATIONS + 1) * 80]));
            if (since == 0 || block.number < since + DELAY) revert TooSoon();
        }

        // an inner node of the tree is 64 bytes and must not pass for a transaction (every transaction that pays a lock
        // is longer), and the first transaction of a block is its coinbase, which pays no lock
        if (rawTx.length <= 64 || index == 0) revert BadTx();
        (bytes32[] memory path, bytes memory coinbase, bytes32[] memory coinbasePath) =
            abi.decode(proof, (bytes32[], bytes, bytes32[]));
        // the proof carries the block's coinbase and its path too: the coinbase is the leftmost leaf, so a payment proven
        // at the same depth is a leaf as well, not an inner node
        if (!_isCoinbase(coinbase)) revert BadTx();
        if (coinbasePath.length != path.length || _climb(_hash(coinbase), coinbasePath, 0) != root) revert NotInBlock();
        txid = _hash(rawTx);
        if (_climb(txid, path, index) != root) revert NotInBlock();
    }

    /// a coinbase without witness data: one input, which spends the null outpoint (32 zero bytes, index 0xffffffff)
    function _isCoinbase(bytes memory t) private pure returns (bool) {
        if (t.length <= 64 || t[4] != 0x01) return false;
        bytes32 prevHash;
        bytes32 prevIndex;
        assembly ("memory-safe") {
            prevHash := mload(add(t, 37))
            prevIndex := mload(add(t, 69))
        }
        return prevHash == 0 && bytes4(prevIndex) == 0xffffffff;
    }

    /// Hand the claim to another account. Standalone path only: a lock reserved by a pool or a gate is never claimed.
    function transfer(bytes32 outputKey, address to) external {
        Lock storage l = locks[outputKey];
        if (l.holder != msg.sender) revert NotHolder();
        if (to == address(0)) revert Zero();
        l.holder = to;
        emit Transferred(outputKey, msg.sender, to);
    }

    /// Give up the claim and name the Bitcoin key the lock is to be opened for. This cannot be undone, and the key is
    /// not checked here. Standalone path only: a pool or a gate keeps the key a burn names in its own `redeemKeyOf`, not
    /// here.
    function burn(bytes32 outputKey, bytes32 redeemKey) external {
        Lock storage l = locks[outputKey];
        if (l.holder != msg.sender) revert NotHolder();
        if (redeemKey == 0) revert Zero();
        l.holder = address(0);
        l.redeemKey = redeemKey;
        emit Burned(outputKey, msg.sender, redeemKey, l.sats);
    }

    /// Bitcoin's double SHA-256
    function _hash(bytes memory data) private pure returns (bytes32) {
        return sha256(abi.encodePacked(sha256(data)));
    }

    /// the merkle root over `node` at position `index`
    function _climb(bytes32 node, bytes32[] memory proof, uint256 index) private pure returns (bytes32) {
        for (uint256 i; i < proof.length; ++i) {
            node = _hash(index & 1 == 0 ? abi.encodePacked(node, proof[i]) : abi.encodePacked(proof[i], node));
            index >>= 1;
        }
        // a position past the depth of the path
        if (index != 0) revert NotInBlock();
        return node;
    }

    /// The value of output `vout` of `t`, which must pay `PROGRAM ‖ <outputKey>`: a taproot output whose key is the
    /// lock's name (`OP_1 PUSH32`). A read past the end of `t` reverts.
    function _paid(bytes calldata t, uint256 vout, bytes32 outputKey) private view returns (uint64) {
        // after the 4 byte version: the inputs, each an outpoint (36 bytes), a script and a sequence (4)
        (uint256 inputs, uint256 p) = _varint(t, 4);
        // no inputs is the marker of a transaction with witness data, whose outputs would be read from the wrong place
        if (inputs == 0) revert BadTx();
        for (uint256 i; i < inputs; ++i) {
            (uint256 len, uint256 q) = _varint(t, p + 36);
            p = q + len + 4;
        }
        // then the outputs, each a value (8 bytes) and a script
        (uint256 outputs, uint256 o) = _varint(t, p);
        if (vout >= outputs) revert NotPaid();
        for (uint256 i; i < vout; ++i) {
            (uint256 len, uint256 q) = _varint(t, o + 8);
            o = q + len;
        }
        (uint256 n, uint256 s) = _varint(t, o + 8);
        if (n != 34 || bytes2(t[s:s + 2]) != PROGRAM || bytes32(t[s + 2:s + 34]) != outputKey) revert NotPaid();
        return uint64(_little(t, o, 8));
    }

    /// The one output of `t` that is an OP_RETURN with the mint tag: script `6a`, a direct push of 42 bytes or 74,
    /// `TXMINT`, the 16 bytes of `mintDomain()`, 20 bytes for `to`, and with 74 a further 32 bytes for `ref`. Every
    /// output of that shape counts, whatever its domain. Reverts unless exactly one does, its domain is this one and its
    /// `to` is not zero.
    function _memo(bytes calldata t) private view returns (address to, bytes32 ref) {
        (uint256 inputs, uint256 p) = _varint(t, 4);
        // no inputs is the marker of a transaction with witness data, whose outputs would be read from the wrong place
        if (inputs == 0) revert BadTx();
        for (uint256 i; i < inputs; ++i) {
            (uint256 len, uint256 q) = _varint(t, p + 36);
            p = q + len + 4;
        }
        (uint256 outputs, uint256 o) = _varint(t, p);
        uint256 found;
        bytes16 domain;
        for (uint256 i; i < outputs; ++i) {
            (uint256 n, uint256 s) = _varint(t, o + 8);
            if ((n == 44 || n == 76) && t[s] == 0x6a && uint8(t[s + 1]) == n - 2 && bytes6(t[s + 2:s + 8]) == MINT_TAG) {
                ++found;
                domain = bytes16(t[s + 8:s + 24]);
                to = address(bytes20(t[s + 24:s + 44]));
                ref = n == 76 ? bytes32(t[s + 44:s + 76]) : bytes32(0);
            }
            o = s + n;
        }
        if (found != 1 || domain != mintDomain() || to == address(0)) revert NoMint();
    }

    /// the CompactSize at `p` and the offset after it. A 9-byte value reverts. A non-minimal width is not refused: a
    /// block that holds one is not a valid Bitcoin block.
    function _varint(bytes calldata t, uint256 p) private pure returns (uint256 value, uint256 next) {
        uint8 first = uint8(t[p]);
        if (first < 0xfd) return (first, p + 1);
        if (first == 0xff) revert BadTx();
        uint256 width = first == 0xfd ? 2 : 4;
        return (_little(t, p + 1, width), p + 1 + width);
    }

    /// a little-endian number of `width` bytes at `p`
    function _little(bytes calldata t, uint256 p, uint256 width) private pure returns (uint256 value) {
        for (uint256 i = width; i > 0; --i) {
            value = (value << 8) | uint8(t[p + i - 1]);
        }
    }
}
