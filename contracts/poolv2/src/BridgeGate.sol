// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {ShieldedPoolV2} from "./ShieldedPoolV2.sol";
import {tokenBalance} from "./TokenBalance.sol";
import {IGateRelay, IGateAncestry, IGateProofVerifier, Ancestry, GATE_REFLECTION_MAX_LAG} from "./GateInterfaces.sol";

/// @title BridgeGate
/// @notice The bridge between ShieldedPoolV2 and Bitcoin for Ethereum-origin assets (ETH and ERC-20s). Immutable, no owner,
///         no setters. It uses only what the pool offers anyone: an ordinary spend that names the gate as recipient and
///         `caller`, and `shield`.
///
///         Ethereum -> Bitcoin (`crossOut`): the user proves an ordinary pool spend that pays `exit` units to this gate. The gate
///         holds the value in escrow and appends the cross-out to its own log: a running hash and the time of each entry.
///         The relay guest takes the log's entries as input and commits the hash it used; `attestReflection` compares that
///         with the gate's own. A cross-out mint (opcode `0x6F`) in a Bitcoin block creates the note iff the entry's time is
///         not later than the block's cutoff (the highest median time past of any reflected block so far, less two hours),
///         so what a block does is fixed by the two chains and not by who proves it.
///
///         The gate takes every asset the pool lists, and the pool's listing is open (`ShieldedPoolV2.register`): there
///         is nothing to list here. An asset's bridge id is made from this chain, this gate and its token, and the first
///         cross-out of an asset records the id for its mints. There is no cap on what the gate holds.
///
///         Bitcoin -> Ethereum (`bridgeMint`): a proof from the mint guest that Bitcoin notes were burned for this gate releases
///         escrow into the pool as a private note (`pool.shield`). A mint can never exceed what was crossed out for that
///         asset (`escrowUnits`), so a forged proof takes at most the escrow of the assets it names.
///
///         `attestReflection` advances the Bitcoin state the mints are proven against: a proof from the relay guest, chained
///         digest to digest, anchored to the header relay's canonical chain `REFLECTION_CONFIRMATIONS` deep and only to a
///         block that has stood there for `ANCHOR_DWELL` Ethereum blocks (`noteAnchor`), so a fork the relay briefly adopts
///         cannot be attested in the same transaction that put it there. A lane that falls more than REFLECTION_MAX_LAG
///         blocks behind recovers through `advanceReflectionAncestry`. The reflection cursor never moves back: if Bitcoin
///         reorganizes deeper than REFLECTION_CONFIRMATIONS after an attestation took in the losing branch, no later batch
///         can continue from it and the lane stops for good (burns already attested still mint).
contract BridgeGate {
    using SafeTransferLib for address;

    // ─────────────────────────── types ───────────────────────────

    /// What the relay guest commits per reflection batch: eleven words, ABI-encoded (each `uint64` zero-padded to a word).
    /// `bitcoinTipHash` is the settled anchor or an ancestor of it within REFLECTION_MAX_LAG or, after a recovery walk, a
    /// block within REFLECTION_MAX_LAG below the recovery checkpoint.
    struct ReflectionPV {
        bytes32 chainBinding; // keccak256(abi.encodePacked(chainid, gate)): the gate's CHAIN_BINDING
        bytes32 priorDigest; // knownReflectionDigest, or a digest recorded against it (`partialBase`)
        bytes32 newDigest;
        bytes32 bitcoinPrevHash; // must equal lastReflectionBlockHash (checked when the batch ends on a block boundary)
        bytes32 bitcoinTipHash; // the batch's last block (becomes `lastReflectionBlockHash` unless the batch is partial)
        uint64 bitcoinHeight;
        bytes32 bitcoinPoolRoot; // zero for a partial batch; otherwise recorded as a known pool root for mints
        bytes32 bitcoinBurnRoot; // the bridge-burn set a mint proves membership against
        uint64 crossOutCount; // length of the prefix of the gate's log the reflection has taken in
        bytes32 crossOutHash; // the running hash of that prefix: must equal the gate's own at that length
        uint64 crossOutCutoff; // highest median time past so far less two hours: every entry this old is in the prefix
    }

    /// One burn to mint, as the mint guest commits it: seven static words.
    struct Mint {
        bytes32 bridgeId;
        bytes32 burnId; // one mint per burn
        uint64 unitsOut; // units shielded into the pool
        uint64 fee; // units paid to `feeTo` (pinned by the burner through destCommitment)
        uint256 inner; // the pool note's secret commitment (below R; the pool re-checks)
        bytes32 memoHash; // keccak256 of the pool memo that must travel with the note (the burner pins it through destCommitment)
        address feeTo; // who is paid `fee` (the burner pins it through destCommitment); zero means whoever submits the mint
    }

    /// What the mint guest commits per proof, ABI-encoded: the version, the gate's binding, the two roots and the burns.
    struct MintPV {
        uint16 version;
        bytes32 chainBinding;
        bytes32 bitcoinBurnRoot; // must be a burn root an attested reflection recorded (knownBurnRoot)
        bytes32 bitcoinPoolRoot; // must be a known pool root
        Mint[] mints;
    }

    // ─────────────────────────── constants ───────────────────────────

    /// The destination chain a cross-out's claim id names: Bitcoin.
    uint16 internal constant DEST_CHAIN_BITCOIN = 1;
    /// The only `MintPV.version` the gate takes.
    uint16 internal constant MINT_VERSION = 1;
    /// Bytes of one `Mint` in the public values (seven static words).
    uint256 internal constant MINT_BYTES = 224;
    /// How far below the settled anchor a batch tip may sit (about two weeks of Bitcoin blocks).
    uint256 internal constant REFLECTION_MAX_LAG = GATE_REFLECTION_MAX_LAG;
    /// The most `REFLECTION_CONFIRMATIONS` may be set to (about a day of Bitcoin blocks). The constructor refuses zero and
    /// anything above it.
    uint256 internal constant MAX_REFLECTION_CONFIRMATIONS = 144;
    /// The fewest `REFLECTION_CONFIRMATIONS` the constructor accepts on Ethereum mainnet.
    uint256 internal constant MIN_MAINNET_CONFIRMATIONS = 12;
    /// Ethereum blocks (about twenty minutes) a matured anchor must stand on the relay's canonical chain before a batch may
    /// anchor to it: the window in which anyone can put the heavier honest chain on the relay if a fork got there first.
    uint256 internal constant ANCHOR_DWELL = 100;
    /// How far (in Bitcoin blocks, a day) the settled anchor may trail the matured one. Past it a `noteAnchor` pair renews it.
    uint256 internal constant ANCHOR_MAX_AGE = 144;
    /// Ethereum blocks (about two days) after the last attestation that ended on a block boundary, past which `crossOut`
    /// takes no new deposits. A cross-out becomes a Bitcoin note only after an attestation has taken its entry in (a
    /// cross-out mint, opcode `0x6F`, in a reflected block then creates it). Anyone can attest, and
    /// one such proof reopens the lane however long it was idle. Burns an attestation already recorded still mint
    /// (`bridgeMint` needs no new attestation).
    uint256 internal constant MAX_LANE_STALE = 14_400;
    /// How old a log entry must be before an attestation may take it in, and how far in the past a batch's cutoff must lie.
    uint256 internal constant CROSSOUT_MIN_AGE = 15 minutes;
    /// Gas a token gets to pay a fee to the recipient its burn names. The transfer gets exactly this much whatever gas limit
    /// the caller of `bridgeMint` chose, so a caller cannot make it fail by its gas limit. A transfer that needs more (the
    /// token's or the recipient's own doing, or state anyone changed first) is not made: the fee goes to the caller (`_pay`).
    /// It is several plain transfers' worth: one to a new holder is about 105,000 gas with a new storage slot at 97,920.
    uint256 internal constant FEE_GAS = 500_000;
    /// Gas that must be left when that transfer is made. A call passes on at most 63/64 of the gas left, so the transfer
    /// gets the whole FEE_GAS only above 507,937 (plus the call's own cost); this is that with room to spare.
    uint256 internal constant FEE_FLOOR = 520_000;

    // ─────────────────────────── immutables ───────────────────────────

    /// The pool the gate escrows for and shields into.
    ShieldedPoolV2 public immutable POOL;
    /// The proof verifier the relay and mint proofs go through.
    IGateProofVerifier public immutable PROOF_VERIFIER;
    /// The relay guest's program key (reflection batches).
    bytes32 public immutable RELAY_VKEY;
    /// The mint guest's program key.
    bytes32 public immutable MINT_VKEY;
    /// The Bitcoin header relay the anchor checks read.
    IGateRelay public immutable HEADER_RELAY;
    /// The Bitcoin-ancestry checks and the recovery walk (`advanceReflectionAncestry`): a stateless contract, see
    /// `IGateAncestry`.
    IGateAncestry public immutable ANCESTRY;
    /// Bitcoin blocks the matured anchor sits below the relay's tip (1 to MAX_REFLECTION_CONFIRMATIONS).
    uint256 public immutable REFLECTION_CONFIRMATIONS;
    /// keccak256(abi.encodePacked(chainid, address(this))): the binding both guests commit in their public values.
    bytes32 public immutable CHAIN_BINDING;

    // ─────────────────────────── storage ───────────────────────────
    // Storage is in the order below. Only what a client needs to build the next proof or a mint has a getter (code is paid
    // for by the byte on some chains, and the gate must fit one transaction there); the rest is internal and readable by slot
    // (`eth_getStorageAt`), in declaration order from slot 0. `ancestry` takes four slots; `pendingSince`,
    // `lastAttestBlock` and `laneOff` share one (the flag is the byte above the two 64-bit numbers).

    /// 0: n -> running hash of the first n cross-outs (0 for n = 0):
    ///    keccak256(CHAIN_BINDING || hash(n-1) || claimId || destCommitment || bridgeId || uint64 units || uint64 time).
    mapping(uint256 => bytes32) public crossOutHashAt;
    /// 1: index (from 0) -> block.timestamp of that cross-out. Non-decreasing in the index.
    mapping(uint256 => uint64) internal crossOutTimeAt;
    /// 2: number of cross-outs recorded.
    uint64 public crossOutCount;

    /// bridgeId -> units the gate holds for it (crossed out, not yet minted back).
    mapping(bytes32 => uint256) public escrowUnits;
    /// bridgeId -> pool asset id (0: no cross-out of that asset yet, so nothing of it is in escrow). Written by the first
    /// cross-out of an asset and never changed: the pool gives a token one asset for good, so an id stands for one asset.
    mapping(bytes32 => uint256) public poolAssetOf;
    /// burnId -> minted: one mint per burn.
    mapping(bytes32 => bool) public minted;

    /// Pool roots an attested reflection has recorded: a mint proves burned-note membership against one of them.
    mapping(bytes32 => bool) internal knownBitcoinRoot;
    /// The state digest the next batch must descend from (the genesis digest until the first attestation).
    bytes32 public knownReflectionDigest;
    /// The Bitcoin block the next batch must start from: the last attested tip (the genesis anchor until the first one).
    bytes32 public lastReflectionBlockHash;
    /// The relay's height for `lastReflectionBlockHash`.
    uint64 internal lastRelayHeight;
    /// The recovery checkpoint and the walk toward the next one (`advanceReflectionAncestry`); all zero until a walk runs.
    Ancestry internal ancestry;
    /// Every burn root an attested reflection has recorded. The burn set only grows (the reflection digest chain is
    /// append-only), so a mint proved against an earlier root stays valid; `minted[burnId]` is the replay guard. A root
    /// never expires: after a Bitcoin reorg deeper than `REFLECTION_CONFIRMATIONS`, burns recorded from the losing branch
    /// stay mintable, bounded by the asset's escrow.
    mapping(bytes32 => bool) internal knownBurnRoot;
    /// The number of cross-out log entries the latest attested reflection has taken in. Only entries below it can become
    /// Bitcoin notes.
    uint64 public attestedCrossOutCount;
    /// The anchor batches are checked against: a matured relay anchor that stood on the canonical chain for ANCHOR_DWELL
    /// Ethereum blocks (the genesis anchor until the first `noteAnchor` pair). It counts only while it is still the
    /// matured anchor or an ancestor of it within ANCHOR_MAX_AGE.
    bytes32 internal settledAnchor;
    /// The matured anchor waiting out its dwell, and the Ethereum block it was first seen at. Nothing replaces it while it
    /// waits on the canonical chain, so a caller cannot restart its clock.
    bytes32 internal pendingAnchor;
    uint64 internal pendingSince;
    /// The Ethereum block of the latest attestation that ended on a block boundary. Zero until the first: the lane is
    /// closed until then (zero is past the bound on any chain beyond its first MAX_LANE_STALE blocks).
    uint64 internal lastAttestBlock;
    /// True while the relay did not hold the last attested Bitcoin block on its chain when `noteAnchor` last ran: no batch
    /// can follow that block, so a cross-out would stay in escrow for good and is refused. Cleared by the next `noteAnchor`
    /// that finds the block on the chain again, and by an attestation that ends on a block boundary. In the slot `crossOut`
    /// reads anyway.
    bool internal laneOff;
    /// State digest of a proof that did not end on a block boundary (it stopped inside a Bitcoin block, or only took in log
    /// entries) -> the `knownReflectionDigest` it descends from. A proof may start from the known digest or from any of these
    /// recorded against it; they stop counting when the known digest moves on. Nothing else is recorded for them.
    mapping(bytes32 => bytes32) internal partialBase;

    /// The reentrancy lock of `crossOut`, `attestReflection` and `bridgeMint`.
    bool transient _locked;
    /// True only while `crossOut` has the pool paying this gate its exit, so ETH the pool sends for any other spend
    /// (a plain transaction that names the gate as recipient or relayer) is refused instead of stranded here.
    bool transient _expectingEth;

    // ─────────────────────────── events / errors ───────────────────────────

    /// The first cross-out of `token`: `bridgeId` is its id on this gate and `poolAsset` the pool's asset id for it.
    event Listed(bytes32 indexed bridgeId, address indexed token, uint256 poolAsset);
    /// A cross-out of `units` pool units was escrowed and appended to the log.
    event CrossOutRecorded(bytes32 indexed claimId, bytes32 destCommitment, bytes32 indexed bridgeId, uint64 units);
    /// A burn was shielded into the pool as a note of `unitsOut` units; `fee` units went to the burner's `feeTo`, or to the
    /// submitter.
    event Minted(bytes32 indexed burnId, bytes32 indexed bridgeId, uint64 unitsOut, uint64 fee, uint256 inner);
    /// A token did not pay the fee for `burnId` to its committed recipient `feeTo` (it refused the recipient, a blocklist
    /// say, or the transfer needed more than FEE_GAS), so `amount` base units of `token` went to `submitter`, the caller of
    /// `bridgeMint`, instead. It follows that burn's `Minted` in the same transaction. Never emitted for ETH, whose fee is
    /// forced to the recipient.
    event FeeRedirected(bytes32 indexed burnId, address indexed feeTo, address indexed submitter, address token, uint256 amount);
    /// An attestation that ended on a block boundary moved the state to `newDigest` at `bitcoinHeight`, ending on block
    /// `tip`. Partial attestations emit nothing.
    event ReflectionAttested(bytes32 newDigest, uint64 bitcoinHeight, bytes32 tip);
    /// The lane started at the relay block `genesisAnchor` (height `genesisHeight`) with the state digest `genesisDigest`.
    /// Emitted once, by the constructor, so the starting state stays readable after the first attestation replaces it.
    event LaneStarted(bytes32 genesisAnchor, bytes32 genesisDigest, uint256 genesisHeight);
    /// `anchor` became the pending anchor and its dwell started.
    event AnchorNoted(bytes32 indexed anchor);
    /// `anchor` stood for ANCHOR_DWELL Ethereum blocks and became the settled anchor.
    event AnchorSettled(bytes32 indexed anchor);

    /// A call into `crossOut`, `attestReflection` or `bridgeMint` while one of them is running.
    error Locked();
    /// A constructor address that is zero.
    error ZeroAddress();
    /// A constructor argument the gate refuses: an address without code, a zero key, anchor or digest, confirmations out of
    /// range, or an anchor the relay holds no height for.
    error BadConfig();
    /// A mint of a bridge id nothing was ever crossed out for.
    error NotListed();
    /// A spend that does not name this gate as recipient and caller.
    error NotForThisGate();
    /// `exitData` that is not one non-zero word.
    error BadDestination();
    /// A cross-out with no exit, or a mint of zero units.
    error ZeroUnits();
    /// The pool's payment did not change the gate's balance by exactly the exit.
    error ShortArrival();
    /// ETH sent to the gate other than the pool's exit inside `crossOut`.
    error OnlyPool();
    /// Public values made for another chain or another gate.
    error ChainMismatch();
    /// A batch that starts from neither the known digest nor a digest recorded against it, or whose new digest is zero.
    error StaleReflectionDigest();
    /// A batch whose tip is below the last attested height.
    error StaleRelayProof();
    /// A batch that ends on a block boundary with a zero burn root.
    error ZeroRoot();
    /// The log prefix a batch took in is not the gate's: below the last attested count, past the log's end, a different
    /// hash, or short of an entry as old as the batch's cutoff.
    error CrossOutCountMismatch();
    /// A batch that does not start at the last attested block, a tip that is not anchored, or a settled anchor that no
    /// longer counts.
    error UnanchoredReflection();
    /// Mint public values of another version.
    error BadVersion();
    /// A mint proved against a burn root no attestation recorded.
    error UnknownBurnRoot();
    /// A mint proved against a pool root no attestation recorded.
    error UnknownPoolRoot();
    /// A burn that was minted before.
    error AlreadyMinted();
    /// A mint and its fee are more than the gate holds of the asset.
    error InsufficientEscrow();
    /// `memos` is not one memo per mint.
    error MemoCountMismatch();
    /// Mint public values whose head or `mints` array does not lie inside the bytes given.
    error BadPublicValues();
    /// A memo that does not hash to the `memoHash` its burn committed.
    error MemoHashMismatch();
    /// `advanceReflectionAncestry` asked for zero steps.
    error ZeroSteps();
    /// A batch that ends on a block boundary without having folded a block.
    error EmptyBatch();
    /// The height a batch commits is not the relay's height for its tip.
    error HeightMismatch();
    /// `crossOut` while the lane is closed: before the first attestation that ends on a block boundary, more than
    /// MAX_LANE_STALE blocks after the latest one, or `laneOff`.
    error LaneStale();
    /// A batch whose cutoff, or the newest log entry it took in, is less than CROSSOUT_MIN_AGE old.
    error CutoffTooRecent();
    /// `bridgeMint` reached a token fee with less than FEE_FLOOR gas left, too little to give the transfer the whole FEE_GAS.
    error LowGas();

    modifier locked() {
        if (_locked) revert Locked();
        _locked = true;
        _;
        _locked = false;
    }

    /// Fixes the pool, the proof verifier, the two program keys, the header relay, the confirmations and the ancestry
    /// contract, and starts the lane at `genesisAnchor_`, a block the relay holds, with the state digest `genesisDigest_`.
    /// The lane is closed (`crossOut` is refused) until the first attestation that ends on a block boundary.
    constructor(
        ShieldedPoolV2 pool_,
        IGateProofVerifier proofVerifier_,
        bytes32 relayVKey_,
        bytes32 mintVKey_,
        IGateRelay headerRelay_,
        uint256 reflectionConfirmations_,
        bytes32 genesisAnchor_,
        bytes32 genesisDigest_,
        IGateAncestry ancestry_
    ) {
        if (
            address(pool_) == address(0) || address(proofVerifier_) == address(0) || address(headerRelay_) == address(0)
                || address(ancestry_) == address(0)
        ) revert ZeroAddress();
        // Everything the gate calls must already be on chain; the deploy scripts land each one before the gate.
        if (
            address(pool_).code.length == 0 || address(proofVerifier_).code.length == 0
                || address(headerRelay_).code.length == 0 || address(ancestry_).code.length == 0
        ) revert BadConfig();
        if (relayVKey_ == 0 || mintVKey_ == 0 || genesisAnchor_ == 0 || genesisDigest_ == 0) revert BadConfig();
        if (reflectionConfirmations_ == 0 || reflectionConfirmations_ > MAX_REFLECTION_CONFIRMATIONS) revert BadConfig();
        // On Ethereum mainnet a batch must sit at least 12 Bitcoin blocks deep.
        if (block.chainid == 1 && reflectionConfirmations_ < MIN_MAINNET_CONFIRMATIONS) revert BadConfig();
        // The relay must know the genesis anchor: its height seeds the lane and 0 would mean "unknown".
        uint256 genesisHeight = headerRelay_.blockHeight(genesisAnchor_);
        if (genesisHeight == 0) revert BadConfig();
        POOL = pool_;
        PROOF_VERIFIER = proofVerifier_;
        RELAY_VKEY = relayVKey_;
        MINT_VKEY = mintVKey_;
        HEADER_RELAY = headerRelay_;
        ANCESTRY = ancestry_;
        REFLECTION_CONFIRMATIONS = reflectionConfirmations_;
        CHAIN_BINDING = keccak256(abi.encodePacked(block.chainid, address(this)));
        lastReflectionBlockHash = genesisAnchor_;
        knownReflectionDigest = genesisDigest_;
        settledAnchor = genesisAnchor_;
        // The lane never goes back past its own genesis: a first batch whose tip sits below the genesis anchor is stale.
        lastRelayHeight = uint64(genesisHeight);
        // `lastAttestBlock` is left at zero: the lane is closed until the first attestation that ends on a block boundary.
        emit LaneStarted(genesisAnchor_, genesisDigest_, genesisHeight);
    }

    /// The pool pays this gate an ETH exit only inside `crossOut`; any other ETH sent by a call is refused, so none is
    /// stranded by mistake.
    receive() external payable {
        if (msg.sender != address(POOL) || !_expectingEth) revert OnlyPool();
    }

    // ─────────────────────────── listing ───────────────────────────

    /// The bridge id of `token` on this gate (address(0) is ETH), whether or not the pool lists the token.
    function bridgeIdFor(address token) public view returns (bytes32) {
        return sha256(abi.encodePacked("tacit-evm-token-v2", uint64(block.chainid), address(this), token));
    }

    // ─────────────────────────── Ethereum -> Bitcoin ───────────────────────────

    /// @notice Crosses a private balance out to Bitcoin. `t` is an ordinary pool spend with this gate as recipient and
    ///         caller and `exitData = abi.encode(destCommitment)`, so the destination is bound by the proof (a relayer
    ///         cannot swap it). The exit is held in escrow and recorded; Bitcoin mints a note worth `exit` units. Refused
    ///         (`LaneStale`) while the lane is closed: before the first attestation that ends on a block boundary (on any
    ///         chain past its first MAX_LANE_STALE blocks: `lastAttestBlock` starts at zero), more than MAX_LANE_STALE
    ///         blocks after the latest one (anyone can attest to open it again), and while `laneOff`
    ///         is set (`noteAnchor` saw the relay without the lane's last attested block). Every asset the pool lists
    ///         crosses; the pool's own `UnknownAsset` refuses one it does not list. There is no way back: escrow leaves
    ///         only through `bridgeMint`. Nothing on chain can check that `destCommitment` is the note leaf the relay
    ///         guest requires of the cross-out mint, so a wallet checks it before it proves. It is the leaf of a Bitcoin
    ///         note of this gate's bridge id for the asset, of exactly `exit` units, homed to an x-only key that is a point
    ///         of the curve and that the receiver signs with as it is, with no Taproot tweak (`crossoutDest` and
    ///         `crossoutKeyHeld` in `dapp/pool-v2/btc-envelopes.js` build and check it). A caller that makes it any other
    ///         way (other units, 32 bytes that are no point, an address's tweaked key it does not sign with) has a
    ///         cross-out that can never be minted, and its exit stays in escrow for good. An exit into a lane that has
    ///         halted stays in escrow, and the gate refuses a dead lane only from the first `noteAnchor` after the relay
    ///         left the lane's block, so a wallet also checks that the relay still holds `lastReflectionBlockHash`.
    function crossOut(ShieldedPoolV2.Transaction calldata t) external locked returns (bytes32 claimId) {
        if (t.recipient != address(this) || t.caller != address(this)) revert NotForThisGate();
        if (laneOff || block.number > uint256(lastAttestBlock) + MAX_LANE_STALE) revert LaneStale();
        if (t.exit == 0) revert ZeroUnits();
        if (t.exitData.length != 32) revert BadDestination();
        bytes32 destCommitment = abi.decode(t.exitData, (bytes32));
        if (destCommitment == 0) revert BadDestination();
        // Every asset the pool lists crosses. A first cross-out records the asset under its bridge id, for the mints.
        address token = POOL.tokenOf(t.asset); // reverts UnknownAsset for an asset the pool does not list
        bytes32 bridgeId = bridgeIdFor(token);
        if (poolAssetOf[bridgeId] == 0) {
            poolAssetOf[bridgeId] = t.asset;
            emit Listed(bridgeId, token, t.asset);
        }

        uint256 amount = uint256(t.exit) * POOL.unitOf(t.asset);
        uint256 before = _balance(token);
        _expectingEth = true;
        POOL.transact(t);
        _expectingEth = false;
        if (_balance(token) - before != amount) revert ShortArrival();

        escrowUnits[bridgeId] += t.exit;
        claimId = keccak256(abi.encodePacked(DEST_CHAIN_BITCOIN, destCommitment, t.nf[0], bridgeId));
        uint256 n = crossOutCount;
        crossOutTimeAt[n] = uint64(block.timestamp);
        crossOutHashAt[n + 1] = keccak256(
            abi.encodePacked(
                CHAIN_BINDING, crossOutHashAt[n], claimId, destCommitment, bridgeId, t.exit, uint64(block.timestamp)
            )
        );
        crossOutCount = uint64(n + 1);
        emit CrossOutRecorded(claimId, destCommitment, bridgeId, t.exit);
    }

    // ─────────────────────────── reflection ───────────────────────────

    /// @notice Advances the attested Bitcoin state with a relay-guest proof. Permissionless. A Bitcoin block too large for
    ///         one proof is folded by several, and a proof may take in cross-out log entries only: a proof that does not end
    ///         on a block boundary only records a digest to continue from (`partialBase`), and one that does is checked like
    ///         any other batch. Only that kind records roots, moves the cursor and restarts the lane clock.
    function attestReflection(bytes calldata publicValues, bytes calldata proof) external locked {
        PROOF_VERIFIER.verifyProof(RELAY_VKEY, publicValues, proof);
        ReflectionPV memory r = abi.decode(publicValues, (ReflectionPV));
        if (r.chainBinding != CHAIN_BINDING) revert ChainMismatch();
        bytes32 known = knownReflectionDigest;
        if (r.priorDigest != known && partialBase[r.priorDigest] != known) revert StaleReflectionDigest();
        if (r.newDigest == 0) revert StaleReflectionDigest();
        _checkLog(r.crossOutCount, r.crossOutHash, r.crossOutCutoff);
        // The guest commits a zero pool root exactly when the state is not one to use yet. It becomes a digest a later proof
        // may start from and nothing more: no root, no tip, no cursor of the lane, no lane clock.
        if (r.bitcoinPoolRoot == 0) {
            partialBase[r.newDigest] = known;
            return;
        }
        // A state between blocks has folded at least one header since the lane's tip.
        if (r.bitcoinTipHash == r.bitcoinPrevHash) revert EmptyBatch();
        if (r.bitcoinBurnRoot == 0) revert ZeroRoot();
        lastAttestBlock = uint64(block.number);
        laneOff = false;
        bytes32 matured = _maturedAnchor();
        _anchor(r.bitcoinPrevHash, r.bitcoinTipHash, _settledAnchor(matured));
        // The height the proof commits is the height the relay holds for that block, so the monotonic height guard below
        // is measured on the relay's own numbers and not only on the prover's.
        if (r.bitcoinHeight != HEADER_RELAY.blockHeight(r.bitcoinTipHash)) revert HeightMismatch();
        if (r.bitcoinHeight < lastRelayHeight) revert StaleRelayProof();

        lastReflectionBlockHash = r.bitcoinTipHash;
        lastRelayHeight = r.bitcoinHeight;
        knownBitcoinRoot[r.bitcoinPoolRoot] = true;
        knownBurnRoot[r.bitcoinBurnRoot] = true;
        attestedCrossOutCount = r.crossOutCount;
        knownReflectionDigest = r.newDigest;
        emit ReflectionAttested(r.newDigest, r.bitcoinHeight, r.bitcoinTipHash);
        _note(matured);
    }

    /// The prefix a batch took in must be the gate's own, old enough, and complete for the batch: no entry left out of it
    /// is as old as the batch's cutoff, and the cutoff is far enough in the past that no new entry can be.
    function _checkLog(uint256 n, bytes32 hash, uint256 cutoff) internal view {
        uint256 live = crossOutCount;
        if (
            n < attestedCrossOutCount || n > live || crossOutHashAt[n] != hash
                || (n != live && crossOutTimeAt[n] <= cutoff)
        ) revert CrossOutCountMismatch();
        uint256 latest = block.timestamp - CROSSOUT_MIN_AGE;
        if (cutoff > latest || (n != 0 && crossOutTimeAt[n - 1] > latest)) revert CutoffTooRecent();
    }

    /// @notice Starts, or completes, the dwell of the relay's current matured anchor. Permissionless: the first call records
    ///         the anchor and the Ethereum block it was seen at; a later call, once ANCHOR_DWELL blocks have passed with
    ///         that anchor on the canonical chain the whole time (the relay's `canonicalSince`, so it does not matter who
    ///         called what in between), settles it. A pending anchor that has left the canonical chain at any point since it
    ///         was noted (or that trails the matured one by more than ANCHOR_MAX_AGE) is dropped and the current one starts
    ///         over. An attestation that ends on a block boundary does the same. It also records whether the relay still holds
    ///         the lane's last attested block (`laneOff`): whoever sees the relay leave that block calls this once and the
    ///         gate takes no more cross-outs until the block is back or a batch is attested.
    function noteAnchor() external {
        laneOff = HEADER_RELAY.canonicalSince(lastReflectionBlockHash) == 0;
        _note(_maturedAnchor());
    }

    function _note(bytes32 matured) internal {
        bytes32 p = pendingAnchor;
        if (p != 0 && _stood(p, matured, pendingSince)) {
            if (block.number < uint256(pendingSince) + ANCHOR_DWELL) return;
            settledAnchor = p;
            emit AnchorSettled(p);
            if (p == matured) return;
        }
        pendingAnchor = matured;
        pendingSince = uint64(block.number);
        emit AnchorNoted(matured);
    }

    /// The settled anchor, valid only while it is still the matured anchor or an ancestor of it within ANCHOR_MAX_AGE, and
    /// has been canonical without interruption for the last ANCHOR_DWELL Ethereum blocks. Reverts with
    /// `UnanchoredReflection` otherwise.
    function _settledAnchor(bytes32 matured) internal view returns (bytes32 s) {
        s = settledAnchor;
        if (!_stood(s, matured, block.number - ANCHOR_DWELL)) revert UnanchoredReflection();
    }

    /// Anchors a reflection batch to canonical Bitcoin. Two independent checks:
    ///   * continuity: `prev` must equal the last attested tip exactly. This is the append-only cursor: no skipping,
    ///     reordering or replay.
    ///   * canonicality, maturity and dwell: `tip` must be the settled anchor (a matured relay anchor, the relay tip walked
    ///     back REFLECTION_CONFIRMATIONS, that has stood on the canonical chain for ANCHOR_DWELL Ethereum blocks) or an
    ///     ancestor of it within REFLECTION_MAX_LAG, so only the relay's own fork choice decides which chain is
    ///     canonical, every folded effect is buried, and a fork the relay adopted a moment ago is never attestable.
    ///     A lane further behind anchors to the recovery checkpoint instead (see `advanceReflectionAncestry`).
    function _anchor(bytes32 prev, bytes32 tip, bytes32 settled) internal view {
        if (prev != lastReflectionBlockHash || tip == 0) revert UnanchoredReflection();
        if (!ANCESTRY.anchored(HEADER_RELAY, tip, settled, ancestry.checkpoint, ancestry.anchor)) revert UnanchoredReflection();
    }

    /// @notice Recovery for a lane more than REFLECTION_MAX_LAG blocks behind the settled anchor, where a batch from the
    ///         last reflected block could otherwise land only by spanning the whole excess in one proof. The checkpoint is
    ///         the block at height(lastReflected) + REFLECTION_MAX_LAG on the parent chain of the settled anchor (the
    ///         settled anchor itself when it is not above that height). A batch tip that is the checkpoint, or an ancestor
    ///         of it within REFLECTION_MAX_LAG, is anchored too, so a batch of at most REFLECTION_MAX_LAG blocks from the
    ///         last reflected block can land. Each call walks at most `maxSteps` parents from the settled anchor toward that
    ///         height (zero is refused, more than REFLECTION_MAX_LAG is taken as REFLECTION_MAX_LAG; the full walk reads
    ///         about two thousand relay slots), keeping its progress in `cursor`, and promotes the block it reaches to the
    ///         checkpoint only on arrival, so the usable checkpoint changes only to the best one for the lane's position and
    ///         a caller can never swap it for a worse one. The target is fixed by chain state, so any caller moves the walk
    ///         the same way, and smaller steps only take more calls to arrive at the same place. Every step is a parent walk
    ///         from a settled anchor, and a checkpoint or cursor counts only while that anchor is still the settled anchor
    ///         or an ancestor of it within REFLECTION_MAX_LAG. The walk itself is `ANCESTRY`'s (a stateless view); the gate
    ///         keeps what it returns. Permissionless.
    function advanceReflectionAncestry(uint256 maxSteps) external {
        if (maxSteps == 0) revert ZeroSteps();
        ancestry = ANCESTRY.advance(
            HEADER_RELAY,
            lastReflectionBlockHash,
            _settledAnchor(_maturedAnchor()),
            ancestry,
            maxSteps > REFLECTION_MAX_LAG ? REFLECTION_MAX_LAG : maxSteps
        );
    }

    function _maturedAnchor() internal view returns (bytes32) {
        return ANCESTRY.maturedAnchor(HEADER_RELAY, REFLECTION_CONFIRMATIONS);
    }

    function _stood(bytes32 h, bytes32 matured, uint256 notAfter) internal view returns (bool) {
        return ANCESTRY.stood(HEADER_RELAY, h, matured, ANCHOR_MAX_AGE, notAfter);
    }

    // ─────────────────────────── Bitcoin -> Ethereum ───────────────────────────

    /// @notice Mints private notes for Bitcoin burns. `memos[i]` is the pool memo for `mints[i]` (empty or the pool's
    ///         MEMO_BYTES long) and must hash to the `memoHash` the burn committed, so a submitter can neither strip nor
    ///         swap the memo that lets the recipient find and spend the note. Anyone may submit; the proof fixes the
    ///         destination note and the memo, and the burner fixes the fee and who gets it (`feeTo`, or whoever submits when
    ///         the burner left it zero), so copying a proof from the mempool and sending it first earns the copier at most
    ///         that burn's fee, and never changes the note.
    ///         A fee in ETH is forced to its recipient. A fee in a token is paid with FEE_GAS: the caller must have
    ///         FEE_FLOOR gas left at each such payment (`LowGas` otherwise, so about 0.52M gas of limit for each token fee
    ///         on top of the mint's own), and a fee the token does not pay its recipient within FEE_GAS goes to the caller
    ///         (`FeeRedirected`). So a recipient that refuses the fee, or needs more than FEE_GAS to take it, never blocks
    ///         a mint: it loses the fee and nothing else, and a burner should name no such `feeTo`.
    ///         That floor is enough when the transfer to the recipient succeeds or fails cheaply. One that uses up its whole
    ///         FEE_GAS leaves the transfer to the caller what remains, under 20,000 gas at the floor: when that is too
    ///         little the mint reverts (`TransferFailed`), and it lands when sent again with a higher gas limit.
    ///         A proof's mints land together or not at all: one mint that is refused reverts the call. A proof that holds a
    ///         burn another proof has minted (`AlreadyMinted`) can never be used, and its other burns need a new proof.
    function bridgeMint(bytes calldata publicValues, bytes calldata proof, bytes[] calldata memos) external locked {
        PROOF_VERIFIER.verifyProof(MINT_VKEY, publicValues, proof);
        MintPV calldata p = _mintPV(publicValues);
        if (p.version != MINT_VERSION) revert BadVersion();
        if (p.chainBinding != CHAIN_BINDING) revert ChainMismatch();
        if (!knownBurnRoot[p.bitcoinBurnRoot]) revert UnknownBurnRoot();
        if (!knownBitcoinRoot[p.bitcoinPoolRoot]) revert UnknownPoolRoot();
        if (memos.length != p.mints.length) revert MemoCountMismatch();

        for (uint256 i; i < p.mints.length; ++i) {
            Mint calldata m = p.mints[i];
            if (keccak256(memos[i]) != m.memoHash) revert MemoHashMismatch();
            if (minted[m.burnId]) revert AlreadyMinted();
            minted[m.burnId] = true;
            if (m.unitsOut == 0) revert ZeroUnits();
            uint256 asset = poolAssetOf[m.bridgeId];
            if (asset == 0) revert NotListed();
            uint256 total = uint256(m.unitsOut) + m.fee;
            if (total > escrowUnits[m.bridgeId]) revert InsufficientEscrow();
            escrowUnits[m.bridgeId] -= total;

            address token = POOL.tokenOf(asset);
            uint256 unit = POOL.unitOf(asset);
            uint256 amount = uint256(m.unitsOut) * unit;
            if (token == address(0)) {
                POOL.shield{value: amount}(asset, m.unitsOut, m.inner, memos[i]);
            } else {
                token.safeApproveWithRetry(address(POOL), amount);
                POOL.shield(asset, m.unitsOut, m.inner, memos[i]);
            }
            emit Minted(m.burnId, m.bridgeId, m.unitsOut, m.fee, m.inner);
            if (m.fee != 0) _pay(m.burnId, token, m.feeTo == address(0) ? msg.sender : m.feeTo, uint256(m.fee) * unit);
        }
    }

    // ─────────────────────────── internals ───────────────────────────

    /// The mint public values in place in calldata (no copy into memory). They are exactly the bytes the proof was made
    /// over, so they are the guest's own canonical encoding; the struct's leading word is the offset of its body.
    /// The shape is checked here as well, so the read never depends on the proof alone: the struct's five head words and the
    /// `mints` array (its length word and every element) all lie inside `publicValues`.
    function _mintPV(bytes calldata publicValues) internal pure returns (MintPV calldata p) {
        bool ok;
        assembly ("memory-safe") {
            let len := publicValues.length
            let base := publicValues.offset
            ok := iszero(lt(len, 192)) // the offset word, then the five head words
            let off := 0
            let arr := 0
            if ok {
                off := calldataload(base)
                ok := iszero(gt(off, sub(len, 160))) // the head words fit after the offset
            }
            if ok {
                arr := calldataload(add(base, add(off, 128)))
                ok := iszero(gt(arr, sub(sub(len, off), 32))) // the array's length word fits
            }
            if ok {
                // and so do its elements
                ok := iszero(gt(calldataload(add(base, add(off, arr))), div(sub(sub(sub(len, off), arr), 32), MINT_BYTES)))
            }
            p := add(base, off)
        }
        if (!ok) revert BadPublicValues();
    }

    function _balance(address token) internal view returns (uint256) {
        return token == address(0) ? address(this).balance : tokenBalance(token, address(this));
    }

    function _pay(bytes32 burnId, address token, address to, uint256 amount) internal {
        // The recipient is fixed by the burn, so one that refuses the fee would otherwise block that burn's mint for good.
        // ETH is forced. A token may refuse the recipient (a blocklist, say) or need more than FEE_GAS to pay it: the fee
        // then goes to the caller instead. The token gets FEE_GAS, no more and no less (`LowGas` when that much cannot be
        // passed on), so a caller cannot make the transfer to the recipient fail by its gas limit.
        if (token == address(0)) {
            to.forceSafeTransferETH(amount);
            return;
        }
        if (gasleft() < FEE_FLOOR) revert LowGas();
        if (!_tryTransfer(token, to, amount, FEE_GAS)) {
            if (!_tryTransfer(token, msg.sender, amount, gasleft())) revert SafeTransferLib.TransferFailed();
            emit FeeRedirected(burnId, to, msg.sender, token, amount);
        }
    }

    /// `safeTransfer` with `gasFor` gas that reports a failure instead of reverting, with the same test of it: the call
    /// failed, or it returned something other than true, or it returned nothing from an address with no code.
    function _tryTransfer(address token, address to, uint256 amount, uint256 gasFor) private returns (bool success) {
        /// @solidity memory-safe-assembly
        assembly {
            mstore(0x14, to)
            mstore(0x34, amount)
            mstore(0x00, 0xa9059cbb000000000000000000000000) // transfer(address,uint256)
            success := call(gasFor, token, 0, 0x10, 0x44, 0x00, 0x20)
            if iszero(and(eq(mload(0x00), 1), success)) { success := lt(or(iszero(extcodesize(token)), returndatasize()), success) }
            mstore(0x34, 0) // restore the part of the free memory pointer that was overwritten
        }
    }
}
