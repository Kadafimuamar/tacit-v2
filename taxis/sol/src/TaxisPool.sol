// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {FeeTerms, IFeeToken} from "./FeeTerms.sol";
import {TaxisLocks, IBitcoinHeaderRelay} from "./TaxisLocks.sol";
import {Secp256k1} from "./Secp256k1.sol";
import {ForkGuard} from "./ForkGuard.sol";

/// the factory that issues Tacit's canonical ERC-20s (contracts/src/CanonicalAssetFactory.sol)
interface ICanonicalAssetFactory {
    function deriveAssetId(address etcher, bytes32 salt, string calldata symbol, uint8 decimals, bytes32 cid)
        external
        view
        returns (bytes32);
    function tokenOf(bytes32 assetId, address minter, string calldata symbol, uint8 decimals, bytes32 cid)
        external
        view
        returns (address);
    function etchCanonical(
        address etcher,
        bytes32 salt,
        address minter,
        string calldata symbol,
        uint8 decimals,
        bytes32 cid
    ) external returns (bytes32 assetId, address token);
}

/// what only the minter of a canonical ERC-20 may do
interface ICanonicalToken {
    function mint(address to, uint256 amount) external;
    function burn(address from, uint256 amount) external;
}

/// @title TaxisPool
/// @notice One token over many Taxis locks of one size. A fixed set of makers, named at deploy, each put a share into
/// a lock; once every one has, anyone lists it, which makes the pool the only account that reserves on it and shows
/// payments to it (`TaxisLocks`). A listed lock is reserved for one recipient (`reserve`) before any Bitcoin is sent to
/// it, and then paid. The payment is shown by anyone (`deposit`), and after a wait and further confirmations anyone has
/// it minted (`finalize`): one lockful, once for the lock, to the recipient it was reserved for. `redeem` burns a lockful
/// from the caller and records the Bitcoin key the caller names on a lock that minted, as the key the lock is to be
/// opened for. See taxis/DESIGN-open-listing.md.
///
/// The token is a canonical Tacit ERC-20 with this pool as its only minter and burner: 18 decimals, `UNIT_SCALE` units
/// to a satoshi.
///
/// What the pool checks before it lists a lock:
/// - every share is for this pool's own statement: the header is built here from the pinned encoder words, the lock's
///   seed and SP1's five public inputs for `gateVkey` over `gateDigest(seed)` (taxis/STATEMENT-v2.md: BLS12-381), which
///   names this chain, this pool and the seed, with the proof nonce that file derives from the header;
/// - every share carries a BIP-340 proof of possession over that header, the maker that sends it and its point, so no
///   maker can cancel another, nor send another's share as its own; no two shares of a seed have the same x;
/// - every maker put in a share, and the lock's name `outputKey` is the BIP-341 taproot output key, with no script tree,
///   of the sum of the shares' points (`Secp256k1.isTweak`);
/// - the seed was never listed, and the key was never reserved.
///
/// The encoder's words are pinned once for every lock, and the first of them, the unknown count of the statement's
/// encoding, is not a constant of the statement: the encoder sizes some of its equations from the values of the public
/// inputs, which carry the seed's gate digest and proof nonce. A seed whose statement encodes to another size than the
/// pinned words (or chunks its remainder differently, `words[5]`) has a header this pool does not build, so its shares
/// are refused (`BadShare`) and it is never listed. The pin has no margin to widen: it is the exact size of the
/// statements the makers produce. A maker tool must therefore check a seed against this pool's `header(seed)` before it
/// encrypts (`taxis share --pool-header`, `v2statement` with the header), and take another seed when it does not fit.
///
/// How a payment becomes tokens:
/// 1. `reserve` names the lock's recipient: an account and a 32-byte reference (zero for a payment without one). The
///    caller, who need not be the recipient, pays `fee()` in `feeToken`, up to the `maxFee` it names, and it is not
///    returned: half of it, rounded down to a multiple of the number of makers, is split equally between the makers (who
///    take theirs with `takeFees`), the rest goes to `BURN`. The fee rises with each reservation and halves in
///    `feeDoubling` seconds without any. A reservation is made once, never lapses and cannot be changed. The fee token
///    and the terms of the fee are fixed at deploy: this pool has no owner and no admin, and nothing can change them.
/// 2. `deposit` shows a payment whose OP_RETURN names that account and that reference, once it is deep enough and waited
///    for by the rules of `TaxisLocks` (`CONFIRMATIONS`, `DELAY`), while the lock has minted nothing. This mints
///    nothing and is not rate limited.
/// 3. `finalize`, no sooner than `MINT_WAIT` after that, checks that the payment's block has been on the relay's chain
///    without interruption since it was shown and has `MINT_CONFIRMATIONS` blocks on it, and mints, within the day's
///    cap. If the block's time on the relay's chain was interrupted, the payment cannot mint from this showing: anyone
///    releases it (`expire`), and it can then be shown again.
/// 4. `redeem` burns the lockful the lock minted, at any time after it minted. A lock mints once, so no other payment
///    shown to it changes what its redeem burns.
///
/// Rules for depositors:
/// - Reserve first, and pay only once the reservation is in a finalized Ethereum block and `reservationOf(outputKey)` is
///   your account and reference. A coin sent to a lock that is not reserved for its payment's recipient can end up with
///   whoever redeems the lock.
/// - Pay the lock exactly `size` satoshis in one output, and in the same transaction add one OP_RETURN output:
///   `6a`, a push of 42 bytes, `TXMINT`, the 16 bytes of `locks.mintDomain()` (this chain and this pool), and the 20
///   bytes of the reserved account (a push of 74 bytes carries 32 more, the reserved reference).
/// - One payment to a lock. To raise the fee or retry, replace the transaction (spend the same coin), so that at most
///   one can confirm. Once the lock has minted, any further coin on it goes to whoever redeems it. To pay again,
///   reserve another lock.
/// - The lock's key is named for a redeemer only after a full lockful has minted to the reserved recipient. If another
///   payment naming the same account and reference mints first, that lockful is the recipient's, in place of the one
///   their own payment would have minted.
/// - Showing carries the header of the payment's block and of the `locks.CONFIRMATIONS()` blocks on it, 80 bytes
///   each, however old the payment is. `finalize` carries none.
/// - Anyone may show or finalize anyone's payment: it mints to the account its transaction names, whoever sends it.
/// - At most `perDay` payments mint in any 24 hours, each exactly `size`, so at most `perDay * size` satoshis mint in a
///   day, whatever a branch of the relay shows. It does not apply to showing.
///
/// There are no dates: listing, reserving, showing, minting and redeeming stay open for as long as the contract exists. On
/// Ethereum mainnet `reserve`, `deposit`, `finalize` and `redeem` also need a fork check from the current epoch
/// (`ForkGuard.checkFork`, anyone may send it), so all four stop if Ethereum moves to a fork the gate program does not
/// read. `expire` makes no fork check, so a showing can always be released. A burn made before that keeps its key recorded;
/// a lock not burned before it cannot be burned after it.
///
/// `redeem` records a key and releases nothing itself: the lock opens through the gate program named by `gateVkey`, which
/// reads `redeemKeyOf`. Before redeeming a lock, check on Bitcoin that its payments are there and nothing was spent from
/// it.
///
/// What holders trust:
/// - The makers. A lock's key is the sum of its shares' scalars, so it is safe if any one maker forgot its share. Every
///   maker's ciphertext must also open, and nothing here can check that: a share's proof shows its maker knows the
///   scalar, never that the file at `uri` encrypts it (or exists, or is made of valid group elements). A maker whose
///   file does not open leaves the lock's coins stuck, and holds the one scalar the lock cannot be opened without; a
///   redeemer who burned for that lock cannot undo the burn. That maker alone cannot spend the lock either. Redeem
///   against a lock whose every file somebody you trust has read, and posted somewhere that outlasts its maker; the
///   risk is bounded by what the lock minted (`size`) for each lock burned.
/// - The gate program named by `gateVkey`: it must open a lock only for the key its burn named, and only to a proof
///   signed by that key.
/// - The header relay: a payment mints only if its block was on the relay's chain when shown, with
///   `locks.CONFIRMATIONS()` blocks on it, the last of them there for `locks.DELAY()` Ethereum blocks, and then stayed
///   there without interruption for at least `MINT_WAIT`, with `MINT_CONFIRMATIONS` blocks on it by then. The relay
///   records the interruptions itself (`canonicalSince`); they happen when anybody gives it Bitcoin's heavier chain. The
///   cap `perDay` bounds what a made-up branch that passes both mints: `perDay * size` satoshis in 24 hours, since each
///   payment is exactly `size`.
/// - The encryption and the Groth16 key behind its statement: the verifying key sealed by the BLS12-381 ceremony
///   `tacit-bls-phase2-wrap` (`tools/bridge/ceremony/groth16_vk.bin`, sha256 bee87987...d850, see
///   taxis/STATEMENT-v2.md), which `taxis share --vk-bin` encrypts to. The header the pool builds pins the statement and
///   not the key, so nothing here can tell which key a maker's file was encrypted to: a file made with
///   `taxis share --dev-key` opens for whoever made that key, and nothing here can show that one was not used. That
///   adds to the trust in the makers above.
contract TaxisPool is ForkGuard {
    /// the symbol of the token of v2 locks (BLS12-381, taxis/STATEMENT-v2.md). The canonical factory names every token
    /// "Tacit Token"; the symbol is part of the asset's identity.
    string private constant SYMBOL = "txBTC2";
    /// token units to a satoshi: 8 decimals on Bitcoin, 18 here
    uint256 public constant UNIT_SCALE = 1e10;
    /// the most makers a pool takes; listing adds one point per maker
    uint256 public constant MAX_MAKERS = 16;
    /// SP1 v6.1.0's vk root (as in contracts/src/TacProvenOracle.sol), the fourth public input
    uint256 public constant VK_ROOT = 0x002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352;
    /// BLS12-381's scalar field, in which every public input of the statement is an element
    uint256 private constant FR = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    bytes32 private constant DIGEST_MASK = bytes32((uint256(1) << 253) - 1);
    /// SP1's field, which each proof-nonce word is reduced into
    uint256 private constant KOALABEAR = 2 ** 31 - 2 ** 24 + 1;
    /// the statement kind "an Ethereum pool's burn" (taxis/DESIGN-gate.md): the kind of every lock this pool lists. It is
    /// in every lock's statement and the gate program reads it: it cannot change once a lock is made
    uint32 public constant KIND_BURN_PLAIN = 1;
    /// the longest `MINT_WAIT` and the most `MINT_CONFIRMATIONS` a pool takes
    uint256 public constant MAX_MINT_WAIT = 7 days;
    uint256 public constant MAX_MINT_CONFIRMATIONS = 432;
    /// the least `MINT_WAIT` and `MINT_CONFIRMATIONS` that a deploy on Ethereum takes
    uint256 public constant MAINNET_MIN_MINT_WAIT = 1 hours;
    uint256 public constant MAINNET_MIN_MINT_CONFIRMATIONS = 12;
    /// where the burned part of a fee goes. TAC has no burn a holder can call; nobody holds this address's key
    address public constant BURN = 0x000000000000000000000000000000000000dEaD;
    /// the most doublings the fee carries: the heat is capped at `feeDoubling * MAX_DOUBLINGS`, so a reservation costs at
    /// most `minFee * 2**MAX_DOUBLINGS`
    uint256 public constant MAX_DOUBLINGS = 100;

    /// the locks contract that reserves this pool's locks and checks the payments shown to them
    TaxisLocks public immutable locks;
    /// satoshis a payment to a lock must carry, and is minted for
    uint64 public immutable size;
    /// the canonical ERC-20 of this pool: `finalize` mints it, `redeem` burns it
    ICanonicalToken public immutable token;
    /// the SP1 program that opens a lock for a burn; the first public input of every lock's statement
    uint256 public immutable gateVkey;
    /// the most payments that mint in any 24 hours
    uint256 public immutable perDay;
    /// seconds between a payment being shown and the earliest it can be finalized
    uint256 public immutable MINT_WAIT;
    /// blocks that must sit on a payment's block, on the relay's chain, when it is finalized
    uint256 public immutable MINT_CONFIRMATIONS;
    /// the token reservations are paid in, and the terms of the fee (see `fee`): set at deploy, never changed
    IFeeToken public immutable feeToken;
    uint256 public immutable minFee;
    uint256 public immutable feeDoubling;
    uint256 public immutable feeStep;

    /// "TXLOCK01" and the encoder's nine words, little-endian, as `file::write_header` writes them
    bytes public headerPrefix;
    /// the makers, named at deploy
    address[] public makers;
    /// a maker's place in `makers`, plus one
    mapping(address => uint256) public makerSlot;

    struct Share {
        bytes32 x;
        uint8 prefix; // 2 or 3, as in a compressed point; zero before the maker shares
    }

    /// the share of the maker at `makers[slot]` in the lock of `seed`
    mapping(bytes32 seed => mapping(uint256 slot => Share)) public shares;
    /// how many makers have shared into the lock of `seed`
    mapping(bytes32 seed => uint256) public shareCount;
    /// the lock listed for a seed, and back
    mapping(bytes32 seed => bytes32) public outputKeyOf;
    mapping(bytes32 outputKey => bytes32) public seedOf;
    /// the key a lock's burn named, by seed: the one slot the gate program reads (taxis/DESIGN-gate.md §2). It is the
    /// mapping at storage slot 7, a constant of that program: the state variables above it keep their number and order.
    mapping(bytes32 seed => bytes32) public redeemKeyOf;
    /// the token units minted on each lock: zero, or one lockful once its payment minted
    mapping(bytes32 outputKey => uint256) public mintedOn;
    /// when each of the last `perDay` mints was made, by mint number modulo `perDay`; the mint that comes `perDay` places
    /// after one may happen only a day after it
    mapping(uint256 place => uint256) public depositTime;
    /// payments minted so far
    uint256 public depositCount;

    /// what a payment shown here minted, by `TaxisLocks.show`'s payment id: who to, how many satoshis, and the
    /// reference its OP_RETURN carried (zero if none)
    struct Payment {
        address to;
        uint64 sats;
        bytes32 ref;
    }

    /// written when the payment mints, and not before
    mapping(bytes32 paymentId => Payment) public paymentOf;

    /// a payment that was shown and has neither minted nor expired
    struct Pending {
        address to;
        uint48 shownAt; // timestamp
        uint64 height; // of the payment's block
        uint64 since; // the relay's `canonicalSince` of the payment's block, as it was when the payment was shown
        bytes32 outputKey;
        bytes32 blockHash; // the payment's block, internal byte order
        bytes32 ref;
    }

    mapping(bytes32 paymentId => Pending) public pendingOf;

    /// who a lock is reserved for: the account and the reference its payment must name
    struct Reservation {
        address to;
        bytes32 ref;
    }

    mapping(bytes32 outputKey => Reservation) public reservationOf;
    /// the fee's heat in seconds as of `heatAt`; it falls by one each second, to zero
    uint192 public heat;
    uint64 public heatAt;
    /// by token (only `feeToken` ever has any): the fees credited to each maker since deploy (every maker shares in
    /// every lock), and what each has taken
    mapping(address token => uint256) public feePerMaker;
    mapping(address token => mapping(address maker => uint256)) public feesTaken;
    /// locks listed
    uint256 public listedCount;

    event Reserved(bytes32 indexed outputKey, address indexed to, bytes32 ref, address indexed by, uint256 fee);
    event FeesTaken(address indexed token, address indexed maker, uint256 amount);

    event Shared(bytes32 indexed seed, address indexed maker, bytes32 x, uint8 prefix, string uri);
    event Listed(bytes32 indexed outputKey, bytes32 indexed seed);
    event Shown(bytes32 indexed outputKey, address indexed to, bytes32 paymentId, bytes32 blockHash, uint256 height);
    event Expired(bytes32 indexed outputKey, bytes32 indexed paymentId);
    /// a payment minted
    event Deposited(bytes32 indexed outputKey, address indexed to, bytes32 paymentId, uint64 sats, bytes32 ref);
    event Redeemed(bytes32 indexed outputKey, address indexed by, bytes32 redeemKey);

    error NotMaker();
    error AlreadyShared();
    error DuplicateShare();
    error BadShare();
    error Incomplete();
    error SeedListed();
    error NotTheKey();
    error NotListed();
    error WrongAmount();
    error BadRecipient();
    error BadWait();
    error NotPending();
    error Interrupted();
    error Shallow();
    error StillValid();
    error Zero();
    error BadGate();
    error BadWords();
    error BadMakers();
    error BadLocks();
    error Capped();
    error AlreadyRedeemed();
    error NotPaid();
    error TooSoon();
    error AlreadyReserved();
    error NotReserved();
    error NotTheReservation();
    error BadFee();
    error FeeAboveMax();
    error TokenFailed();
    error WrongFeeToken();
    error AlreadyMinted();

    constructor(
        ICanonicalAssetFactory factory,
        TaxisLocks locks_,
        uint64 size_,
        address[] memory makers_,
        uint256 gateVkey_,
        uint64[9] memory words,
        uint256 perDay_,
        uint256 mintWait_,
        uint256 mintConfirmations_,
        FeeTerms memory fees
    ) {
        if (size_ == 0 || gateVkey_ == 0 || perDay_ == 0 || mintConfirmations_ == 0) revert Zero();
        if (fees.token.code.length == 0 || fees.minFee == 0 || fees.doubling == 0 || fees.step == 0) revert BadFee();
        feeToken = IFeeToken(fees.token);
        minFee = fees.minFee;
        feeDoubling = fees.doubling;
        feeStep = fees.step;
        if (
            mintWait_ > MAX_MINT_WAIT || mintConfirmations_ > MAX_MINT_CONFIRMATIONS
                || (
                    block.chainid == 1
                        && (mintWait_ < MAINNET_MIN_MINT_WAIT || mintConfirmations_ < MAINNET_MIN_MINT_CONFIRMATIONS)
                )
        ) revert BadWait();
        // the gate's key is a public input of every statement: an element of the field, never a reduced alias of one
        if (gateVkey_ >= FR) revert BadGate();
        // each of the encoder's words is positive: a zero one is no encoding of any system
        for (uint256 i; i < 9; ++i) {
            if (words[i] == 0) revert BadWords();
        }
        // only this pool reserves on its locks contract, so nobody takes a key there before the pool lists it; and the locks
        // read taproot outputs (`0x5120`), which is what a lock's name `outputKey` is
        if (locks_.RESERVER() != address(this) || locks_.PROGRAM() != bytes2(0x5120)) revert BadLocks();
        // two at least: with one maker the lock's key is that maker's alone
        if (makers_.length < 2 || makers_.length > MAX_MAKERS) revert BadMakers();
        for (uint256 i; i < makers_.length; ++i) {
            if (makers_[i] == address(0) || makerSlot[makers_[i]] != 0) revert BadMakers();
            makerSlot[makers_[i]] = i + 1;
        }
        makers = makers_;
        locks = locks_;
        size = size_;
        gateVkey = gateVkey_;
        perDay = perDay_;
        MINT_WAIT = mintWait_;
        MINT_CONFIRMATIONS = mintConfirmations_;
        bytes memory prefix = "TXLOCK01";
        for (uint256 i; i < 9; ++i) {
            prefix = abi.encodePacked(prefix, _le64(words[i]));
        }
        headerPrefix = prefix;
        // the token's id and address follow from this pool's, so one that someone etched first is this same token
        bytes32 id = factory.deriveAssetId(address(this), bytes32(0), SYMBOL, 18, bytes32(0));
        address t = factory.tokenOf(id, address(this), SYMBOL, 18, bytes32(0));
        if (t == address(0)) {
            (, t) = factory.etchCanonical(address(this), bytes32(0), address(this), SYMBOL, 18, bytes32(0));
        }
        token = ICanonicalToken(t);
    }

    /// the number of makers
    function makerCount() external view returns (uint256) {
        return makers.length;
    }

    /// The statement bytes S of taxis/STATEMENT-v2.md, the gate's only public value:
    /// "tacit-taxis-statement-v2" ‖ u32 kind ‖ u32 len ‖ params, integers little-endian. This kind's params are
    /// u64 chainid ‖ pool (20 bytes) ‖ seed (32 bytes).
    function gateValues(bytes32 seed) public view returns (bytes memory) {
        return abi.encodePacked(
            "tacit-taxis-statement-v2", _le32(KIND_BURN_PLAIN), _le32(60), _le64(uint64(block.chainid)), address(this), seed
        );
    }

    /// SP1's digest of `gateValues`: sha256 with the top 3 bits cleared
    function gateDigest(bytes32 seed) public view returns (bytes32) {
        return sha256(gateValues(seed)) & DIGEST_MASK;
    }

    /// The ciphertext id: the sha256 of the header without its public inputs (magic, the nine words, the seed), fixed
    /// before any share is made. Every share of a lock is encrypted under the same header, so under the same id.
    function ciphertextId(bytes32 seed) public view returns (bytes32) {
        return sha256(abi.encodePacked(headerPrefix, seed));
    }

    /// The proof nonce (taxis/STATEMENT-v2.md): the first 16 bytes of sha256("tacit-taxis-nonce-v2" ‖ id) as four u32 words,
    /// each read big-endian, as SP1 packs them into one input: each word reduced into SP1's field (KoalaBear, as
    /// `from_canonical_u32` does in a release build), then Σ word · 2^(31·(3−i)). A decryptor passes the reduced words.
    function proofNonce(bytes32 seed) public view returns (uint256 n) {
        bytes32 h = sha256(abi.encodePacked("tacit-taxis-nonce-v2", ciphertextId(seed)));
        for (uint256 i; i < 4; ++i) {
            uint256 w = uint32(bytes4(h << (32 * i))) % KOALABEAR;
            n = (n << 31) | w;
        }
    }

    /// the header every share of this seed is encrypted under: prefix, seed, and the five public inputs
    /// [gateVkey, gateDigest, exit code 0, VK_ROOT, proofNonce], each little-endian as arkworks writes an Fr
    function header(bytes32 seed) public view returns (bytes memory) {
        return abi.encodePacked(
            headerPrefix,
            seed,
            _le256(gateVkey),
            _le256(uint256(gateDigest(seed))),
            bytes32(0),
            _le256(VK_ROOT),
            _le256(proofNonce(seed))
        );
    }

    /// Put your share into the lock with this seed, once. `point` is the share's compressed point and `proof` its
    /// BIP-340 signature over sha256("tacit-taxis/share/v2" ‖ header(seed) ‖ sender (20 bytes) ‖ point), as
    /// `lock::Share` makes them: the sender is in it, so a proof made for one maker's share is no proof for another's.
    /// A point whose x is already one of this seed's shares is refused (the sum of the points cannot take it).
    /// `uri` says where the ciphertext is. If this is the last maker's share and `outputKey` is not zero, the lock is
    /// listed in the same call, so nobody sees its key before it is the pool's.
    function share(bytes32 seed, bytes calldata point, bytes calldata proof, string calldata uri, bytes32 outputKey)
        external
    {
        uint256 slot = makerSlot[msg.sender];
        if (slot == 0) revert NotMaker();
        if (outputKeyOf[seed] != 0) revert SeedListed();
        Share storage s = shares[seed][slot - 1];
        if (s.prefix != 0) revert AlreadyShared();
        if (point.length != 33 || (point[0] != 0x02 && point[0] != 0x03)) revert BadShare();
        uint256 x = uint256(bytes32(point[1:]));
        // on the curve, and its maker knows its scalar
        Secp256k1.lift(x, point[0] == 0x03);
        bytes32 challenge = sha256(abi.encodePacked("tacit-taxis/share/v2", header(seed), msg.sender, point));
        if (!Secp256k1.verify(x, challenge, proof)) revert BadShare();
        for (uint256 i; i < makers.length; ++i) {
            Share storage other = shares[seed][i];
            if (other.prefix != 0 && uint256(other.x) == x) revert DuplicateShare();
        }
        s.x = bytes32(x);
        s.prefix = uint8(point[0]);
        uint256 count = ++shareCount[seed];
        emit Shared(seed, msg.sender, bytes32(x), uint8(point[0]), uri);
        if (count == makers.length && outputKey != 0) _list(seed, outputKey);
    }

    /// Take a lock every maker has shared into, into the pool, under `outputKey`: the BIP-341 output key, with no script
    /// tree, of the sum of its shares' points (`NotTheKey` otherwise). The pool reserves the key on `locks`. Anyone may.
    function list(bytes32 seed, bytes32 outputKey) external {
        _list(seed, outputKey);
    }

    function _list(bytes32 seed, bytes32 outputKey) private {
        if (outputKeyOf[seed] != 0) revert SeedListed();
        uint256 n = makers.length;
        if (shareCount[seed] != n) revert Incomplete();
        Share storage first = shares[seed][0];
        uint256 x = uint256(first.x);
        uint256 y = Secp256k1.lift(x, first.prefix == 3);
        bool inf;
        for (uint256 i = 1; i < n; ++i) {
            Share storage s = shares[seed][i];
            uint256 sx = uint256(s.x);
            (x, y, inf) = Secp256k1.addAny(x, y, inf, sx, Secp256k1.lift(sx, s.prefix == 3));
        }
        // a sum at infinity is no key
        if (inf) revert Secp256k1.BadPoint();
        if (!Secp256k1.isTweak(x, uint256(outputKey))) revert NotTheKey();
        ++listedCount;
        outputKeyOf[seed] = outputKey;
        seedOf[outputKey] = seed;
        // reverts if the key was reserved before; only this pool can reserve on its locks contract
        locks.reserve(outputKey);
        emit Listed(outputKey, seed);
    }

    /// What a reservation costs now, in `feeToken`: `minFee` times 2 to the power `heat / feeDoubling`, with the fractional
    /// part of the power taken linearly. Each reservation adds `feeStep` to the heat, up to `feeDoubling * MAX_DOUBLINGS`,
    /// and each second takes one off, so nothing here reads a price or has anyone to set it.
    function fee() public view returns (uint256) {
        return _feeAt(_heatNow());
    }

    function _heatNow() private view returns (uint256) {
        uint256 h = heat;
        uint256 idle = block.timestamp - heatAt;
        return idle < h ? h - idle : 0;
    }

    function _feeAt(uint256 h) private view returns (uint256) {
        uint256 d = feeDoubling;
        return ((minFee << (h / d)) * (d + h % d)) / d;
    }

    /// Reserve a listed lock for one recipient, before anything is paid to it: the account `to` and the reference `ref`
    /// (zero for none) that the payment's OP_RETURN will name. The caller pays `fee()` in `feeToken`, which it must have
    /// approved to this pool, and the call reverts if that is over `maxFee`, or if `feeToken` is not the token the caller
    /// names in `payIn`. Half of the fee, rounded down to a multiple of the number of makers, is credited to the makers in
    /// equal parts (`takeFees`); the rest goes to `BURN`. The caller and `to` may differ; `to` is not zero, the token, this
    /// pool or `locks`. Once per lock, and for good: a payment may confirm late, so a reservation does not lapse. On
    /// Ethereum mainnet it needs a fork check from the current epoch (`ForkGuard`).
    function reserve(bytes32 outputKey, address to, bytes32 ref, address payIn, uint256 maxFee) external onKnownFork {
        IFeeToken t = feeToken;
        if (payIn != address(t)) revert WrongFeeToken();
        if (!_listed(outputKey)) revert NotListed();
        if (reservationOf[outputKey].to != address(0)) revert AlreadyReserved();
        // the token refuses the first as a recipient, and the other two could never move what they were minted
        if (to == address(0) || to == address(token) || to == address(this) || to == address(locks)) {
            revert BadRecipient();
        }
        uint256 h = _heatNow();
        uint256 price = _feeAt(h);
        if (price > maxFee) revert FeeAboveMax();
        uint256 next = h + feeStep;
        uint256 most = feeDoubling * MAX_DOUBLINGS;
        heat = uint192(next < most ? next : most);
        heatAt = uint64(block.timestamp);
        reservationOf[outputKey] = Reservation(to, ref);
        // the makers' half in equal parts; what does not divide is burned with the other half
        uint256 n = makers.length;
        uint256 each = price / 2 / n;
        feePerMaker[payIn] += each;
        if (each != 0 && !t.transferFrom(msg.sender, address(this), each * n)) revert TokenFailed();
        if (!t.transferFrom(msg.sender, BURN, price - each * n)) revert TokenFailed();
        emit Reserved(outputKey, to, ref, msg.sender, price);
    }

    /// Take your part of the reservation fees credited so far, paid in `payIn`, which must be `feeToken`: no other token is
    /// ever credited here, so any other reverts `Zero`. Makers only.
    function takeFees(address payIn) external {
        if (makerSlot[msg.sender] == 0) revert NotMaker();
        uint256 owed = feePerMaker[payIn] - feesTaken[payIn][msg.sender];
        if (owed == 0) revert Zero();
        feesTaken[payIn][msg.sender] += owed;
        if (!IFeeToken(payIn).transfer(msg.sender, owed)) revert TokenFailed();
        emit FeesTaken(payIn, msg.sender, owed);
    }

    /// Show a payment to a reserved lock: `TaxisLocks.show` checks that the transaction is on the relay's chain, pays this
    /// lock in output `vout` and carries one OP_RETURN for this pool naming the account (and optionally a reference), and
    /// that this payment is not already shown. Anyone may send this; the arguments are those of `TaxisLocks.show`. The
    /// payment must be of exactly `size` satoshis, name exactly the lock's reservation, and the lock must not have minted.
    /// Nothing mints here: the payment is recorded in `pendingOf` for `finalize`. A revert undoes everything, so a payment
    /// refused uses nothing up. On Ethereum mainnet it needs a fork check from the current epoch (`ForkGuard`).
    /// Returns the payment's id.
    function deposit(
        bytes32 outputKey,
        bytes calldata newHeaders,
        bytes calldata headers,
        uint256 height,
        bytes calldata rawTx,
        bytes calldata proof,
        uint256 index,
        uint256 vout
    ) external onKnownFork returns (bytes32 paymentId) {
        if (!_listed(outputKey)) revert NotListed();
        if (redeemKeyOf[seedOf[outputKey]] != 0) revert AlreadyRedeemed();
        if (mintedOn[outputKey] != 0) revert AlreadyMinted();
        Reservation memory r = reservationOf[outputKey];
        if (r.to == address(0)) revert NotReserved();
        uint64 sats;
        address to;
        bytes32 ref;
        bytes32 blockHash;
        (paymentId, sats, to, ref, blockHash) =
            locks.show(outputKey, newHeaders, headers, height, rawTx, proof, index, vout);
        // exactly one lockful. The amount is a raw 64-bit field of the transaction
        if (sats != size) revert WrongAmount();
        if (to != r.to || ref != r.ref) revert NotTheReservation();

        uint256 since = locks.relay().canonicalSince(blockHash);
        if (since == 0) revert Interrupted();
        pendingOf[paymentId] = Pending(to, uint48(block.timestamp), uint64(height), uint64(since), outputKey, blockHash, ref);
        emit Shown(outputKey, to, paymentId, blockHash, height);
    }

    /// Mint a shown payment, no sooner than `MINT_WAIT` after it was shown: its block must have been on the relay's chain
    /// without interruption since, and have `MINT_CONFIRMATIONS` blocks on it, and its lock must not have minted. Reverts
    /// `Capped` while the day's mints are used up; the payment mints in a later call. Anyone may send this. On Ethereum
    /// mainnet it needs a fork check from the current epoch (`ForkGuard`).
    function finalize(bytes32 paymentId) external onKnownFork {
        Pending memory p = pendingOf[paymentId];
        if (p.to == address(0)) revert NotPending();
        if (mintedOn[p.outputKey] != 0) revert AlreadyMinted();
        if (block.timestamp < uint256(p.shownAt) + MINT_WAIT) revert TooSoon();
        IBitcoinHeaderRelay relay = locks.relay();
        if (relay.canonicalSince(p.blockHash) != p.since) revert Interrupted();
        if (relay.tipHeight() < uint256(p.height) + MINT_CONFIRMATIONS) revert Shallow();

        // at most `perDay` in any 24 hours: the mint `perDay` places back must be a day old
        uint256 n = depositCount++;
        if (n >= perDay && block.timestamp < depositTime[n % perDay] + 1 days) revert Capped();
        depositTime[n % perDay] = block.timestamp;

        delete pendingOf[paymentId];
        uint256 amount = uint256(size) * UNIT_SCALE;
        mintedOn[p.outputKey] = amount;
        paymentOf[paymentId] = Payment(p.to, size, p.ref);
        token.mint(p.to, amount);
        emit Deposited(p.outputKey, p.to, paymentId, size, p.ref);
    }

    /// Release a shown payment that can no longer mint from this showing: its block left the relay's chain after it was
    /// shown (whether or not it has come back). Anyone may. The payment can then be shown again while its lock has not minted.
    function expire(bytes32 paymentId) external {
        Pending memory p = pendingOf[paymentId];
        if (p.to == address(0)) revert NotPending();
        if (locks.relay().canonicalSince(p.blockHash) == p.since) revert StillValid();
        delete pendingOf[paymentId];
        locks.unshow(paymentId);
        emit Expired(p.outputKey, paymentId);
    }

    /// Burn the lockful a lock minted (`mintedOn`) from the caller and name the Bitcoin key that the lock is to be opened
    /// for. Once per lock, at any time after it minted. This cannot be undone: make sure the key is one you hold. The gate
    /// program's signature check needs it to be a BIP-340 key (an x-coordinate on the curve), and that is checked here, so
    /// a mistyped key reverts instead of leaving a lock nobody can open. On Ethereum mainnet it needs a fork check from
    /// the current epoch (`ForkGuard`). Any holder of the lockful may name any listed lock that minted: the token is a
    /// claim on the pooled locks, not on one, so locks nobody checked tend to be the ones left unredeemed.
    function redeem(bytes32 outputKey, bytes32 redeemKey) external onKnownFork {
        // only a lock the pool listed backs the token
        if (!_listed(outputKey)) revert NotListed();
        uint256 amount = mintedOn[outputKey];
        if (amount == 0) revert NotPaid();
        bytes32 seed = seedOf[outputKey];
        if (redeemKeyOf[seed] != 0) revert AlreadyRedeemed();
        // reverts with NotOnCurve unless some point has this x; zero has none
        Secp256k1.lift(uint256(redeemKey), false);

        // the minter may burn from any holder; only ever the caller's. Reverts unless they hold that much
        token.burn(msg.sender, amount);
        // once: a named key blocks a second redeem
        redeemKeyOf[seed] = redeemKey;
        emit Redeemed(outputKey, msg.sender, redeemKey);
    }

    /// whether the pool is the lock's reserver, which only `list` makes it
    function _listed(bytes32 outputKey) private view returns (bool) {
        (,, address reserver,,) = locks.locks(outputKey);
        return reserver == address(this);
    }

    function _le64(uint64 v) private pure returns (bytes8 out) {
        for (uint256 i; i < 8; ++i) {
            out |= bytes8(bytes1(uint8(v >> (8 * i)))) >> (8 * i);
        }
    }

    function _le32(uint32 v) private pure returns (bytes4 out) {
        for (uint256 i; i < 4; ++i) {
            out |= bytes4(bytes1(uint8(v >> (8 * i)))) >> (8 * i);
        }
    }

    function _le256(uint256 v) private pure returns (bytes32) {
        v = ((v & 0xFF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00) >> 8)
            | ((v & 0x00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF) << 8);
        v = ((v & 0xFFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000) >> 16)
            | ((v & 0x0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF) << 16);
        v = ((v & 0xFFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000) >> 32)
            | ((v & 0x00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF) << 32);
        v = ((v & 0xFFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF0000000000000000) >> 64)
            | ((v & 0x0000000000000000FFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF) << 64);
        return bytes32((v >> 128) | (v << 128));
    }
}
