// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {TaxisLocks, IBitcoinHeaderRelay} from "../src/TaxisLocks.sol";
import {TaxisPool, ICanonicalAssetFactory, FeeTerms} from "../src/TaxisPool.sol";
import {Secp256k1} from "../src/Secp256k1.sol";
import {AnyBlock, StandInFactory, StandInToken, IToken, Wallet, StandInTac} from "./TaxisPool.t.sol";

/// Tests added after a mutation pass over TaxisPool, TaxisLocks and Secp256k1 (taxis/sol, 2026-12-14): each pins a
/// condition that a one-line change to `src/` left unnoticed by the suite before. See the test names for the line.
interface Vm {
    function etch(address, bytes calldata) external;
    function prank(address) external;
    function expectRevert(bytes4) external;
    function expectRevert() external;
    function expectEmit(bool, bool, bool, bool, address) external;
    function getNonce(address) external view returns (uint64);
    function computeCreateAddress(address, uint256) external pure returns (address);
    function createWallet(uint256) external returns (Wallet memory);
    function warp(uint256) external;
    function roll(uint256) external;
}

/// a factory that, like the real one, finds a token only by the parameters it was etched with
contract StrictFactory {
    mapping(bytes32 => address) made;

    function deriveAssetId(address etcher, bytes32 salt, string calldata symbol, uint8 decimals, bytes32 cid)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(etcher, salt, symbol, decimals, cid));
    }

    function tokenOf(bytes32 id, address minter, string calldata symbol, uint8 decimals, bytes32 cid)
        external
        view
        returns (address)
    {
        return made[keccak256(abi.encode(id, minter, symbol, decimals, cid))];
    }

    function etchCanonical(
        address etcher,
        bytes32 salt,
        address minter,
        string calldata symbol,
        uint8 decimals,
        bytes32 cid
    ) external returns (bytes32 id, address token) {
        id = deriveAssetId(etcher, salt, symbol, decimals, cid);
        bytes32 slot = keccak256(abi.encode(id, minter, symbol, decimals, cid));
        require(made[slot] == address(0));
        made[slot] = token = address(new StandInToken(minter, symbol));
    }
}

/// a relay that remembers what it was advanced with
contract RecordingRelay is IBitcoinHeaderRelay {
    bytes32 public root;
    uint256 public advanced;
    bytes32 public lastAdvance;

    function set(bytes32 root_) external {
        root = root_;
    }

    function advanceTip(bytes calldata headers) external {
        advanced++;
        lastAdvance = keccak256(headers);
    }

    function tipHeight() external pure returns (uint256) {
        return 0;
    }

    function tip() external pure returns (bytes32) {
        return bytes32(uint256(1));
    }

    function blockTimestamp(bytes32) external view returns (uint32) {
        return uint32(block.timestamp);
    }

    function canonicalSince(bytes32) external pure returns (uint256) {
        return 1;
    }

    function verifyBlock(bytes calldata, uint256, uint256)
        external
        view
        returns (bytes32)
    {
        return root;
    }
}

/// the library's internal functions, as external calls
contract CurveHarness {
    function lift(uint256 x, bool odd) external view returns (uint256) {
        return Secp256k1.lift(x, odd);
    }

    function add(uint256 x1, uint256 y1, uint256 x2, uint256 y2) external view returns (uint256, uint256) {
        return Secp256k1.add(x1, y1, x2, y2);
    }

    function addAny(uint256 x1, uint256 y1, bool inf1, uint256 x2, uint256 y2) external view returns (uint256, uint256, bool) {
        return Secp256k1.addAny(x1, y1, inf1, x2, y2);
    }

    function verify(uint256 px, bytes32 m, bytes memory sig) external view returns (bool) {
        return Secp256k1.verify(px, m, sig);
    }

    function isMulG(uint256 x, uint256 y, uint256 t) external view returns (bool) {
        return Secp256k1.isMulG(x, y, t);
    }
}
/// Pool side: the constructor, shares, listing, deposits, redeeming, the events. The helpers follow TaxisPool.t.sol's.
contract TaxisMutationGapsTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    uint64 constant SIZE = 10_000;
    uint256 constant LOCKFUL = 1e14;
    address constant FACTORY = 0x0000000042c2D57499Df64BAF81bfA2C6E100535;
    address constant ALICE = address(0xa11ce);
    address constant BOB = address(0xb0b);
    uint256 constant N = Secp256k1.N;
    uint256 constant GATE = 0x00aa5d8bcd46ce0ea2d0a1b3ba1c4b1e16d6a3f2e3c7d0c2d0b1a3e1f2c3d4e5;
    uint256 constant MAKERS = 3;
    uint256 constant PER_DAY = 2;
    uint96 constant MIN_FEE = 2e18;
    uint32 constant DOUBLING = 1 days;
    uint32 constant STEP = 6 hours;
    StandInTac tac;

    function terms() internal view returns (FeeTerms memory) {
        return FeeTerms(address(tac), MIN_FEE, DOUBLING, STEP);
    }
    bytes32 constant NEW_KEY = 0x5560d779699793a271c114db0e356f47c25d778e3d3fd6587814c4c9340c98d3;
    bytes constant COINBASE = hex"01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0451010151ffffffff0100f2052a01000000015100000000";
    bytes32 immutable SIBLING = sha256(abi.encodePacked(sha256(COINBASE)));
    /// the header of the payments' block, as far as the stand-in relay is concerned
    bytes HDR = new bytes(80);

    AnyBlock relay;
    TaxisLocks locks;
    TaxisPool pool;
    ICanonicalAssetFactory factory;
    IToken token;

    function setUp() public {
        relay = new AnyBlock();
        // at an address of its own, so the pool's address (which a share made elsewhere names) does not move
        tac = StandInTac(address(0x7AC));
        vm.etch(address(tac), type(StandInTac).runtimeCode);
        tac.give(address(this), 1e40);
        factory = ICanonicalAssetFactory(FACTORY.code.length != 0 ? FACTORY : address(new StandInFactory()));
        pool = deployPool(makerList(MAKERS));
        tac.approve(address(pool), type(uint256).max);
        locks = pool.locks();
        token = IToken(address(pool.token()));
    }

    // ---- fixtures, as in TaxisPool.t.sol ----

    function maker(uint256 i) internal pure returns (address) {
        return address(uint160(0xa0 + i));
    }

    function makerList(uint256 n) internal pure returns (address[] memory m) {
        m = new address[](n);
        for (uint256 i; i < n; ++i) {
            m[i] = maker(i);
        }
    }

    function words() internal pure returns (uint64[9] memory) {
        return [uint64(100), 128, 8, 8, 3, 1, 1, 64, 64];
    }

    function locksForNext() internal returns (TaxisLocks) {
        address next = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        return new TaxisLocks(relay, 1, 0, next);
    }

    function poolOn(TaxisLocks l, address[] memory m) internal returns (TaxisPool) {
        return new TaxisPool(factory, l, SIZE, m, GATE, words(), PER_DAY, 0, 1, terms());
    }

    function deployPool(address[] memory m) internal returns (TaxisPool) {
        return poolOn(locksForNext(), m);
    }

    function scalar(bytes32 seed, uint256 i) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode("share", seed, i))) % N;
    }

    function pointOf(uint256 d) internal returns (bytes memory) {
        Wallet memory w = vm.createWallet(d);
        return abi.encodePacked(w.publicKeyY & 1 == 1 ? bytes1(0x03) : bytes1(0x02), bytes32(w.publicKeyX));
    }

    /// BIP-340 by the x-only key of d over m
    function sign(uint256 d, bytes32 m) internal returns (bytes memory) {
        Wallet memory p = vm.createWallet(d);
        if (p.publicKeyY & 1 == 1) d = N - d;
        uint256 k = uint256(keccak256(abi.encode("nonce", d, m))) % N;
        Wallet memory r = vm.createWallet(k);
        if (r.publicKeyY & 1 == 1) k = N - k;
        uint256 e = uint256(Secp256k1.tagged("BIP0340/challenge", abi.encodePacked(r.publicKeyX, p.publicKeyX, m))) % N;
        return abi.encodePacked(r.publicKeyX, addmod(k, mulmod(e, d, N), N));
    }

    function challenge(bytes memory head, address by, bytes memory point) internal pure returns (bytes32) {
        return sha256(abi.encodePacked("tacit-taxis/share/v2", head, by, point));
    }

    function shareOf(bytes32 seed, uint256 i) internal returns (bytes memory point, bytes memory proof) {
        uint256 d = scalar(seed, i);
        point = pointOf(d);
        proof = sign(d, challenge(pool.header(seed), maker(i), point));
    }

    function shareAs(uint256 i, bytes32 seed, bytes32 key) internal {
        (bytes memory point, bytes memory proof) = shareOf(seed, i);
        vm.prank(maker(i));
        pool.share(seed, point, proof, "ipfs://ciphertext", key);
    }

    function shareAll(bytes32 seed, bytes32 key) internal {
        for (uint256 i; i < MAKERS; ++i) {
            shareAs(i, seed, key);
        }
    }

    /// the output key the shares of `seed` add up to, and whether its y is odd
    function outputKeyOf(bytes32 seed) internal returns (bytes32 key, bool odd) {
        uint256 sum;
        for (uint256 i; i < MAKERS; ++i) {
            sum = addmod(sum, scalar(seed, i), N);
        }
        Wallet memory p = vm.createWallet(sum);
        if (p.publicKeyY & 1 == 1) sum = N - sum;
        uint256 t = uint256(Secp256k1.tagged("TapTweak", abi.encodePacked(p.publicKeyX)));
        Wallet memory q = vm.createWallet(addmod(sum, t, N));
        return (bytes32(q.publicKeyX), q.publicKeyY & 1 == 1);
    }

    /// the first seed after `from` whose lock key has the given parity
    function seedWith(bool odd, uint256 from) internal returns (bytes32 seed, bytes32 key) {
        for (uint256 i = from;; ++i) {
            seed = keccak256(abi.encode("parity", i));
            bool o;
            (key, o) = outputKeyOf(seed);
            if (o == odd) return (seed, key);
        }
    }

    function le8(uint64 sats) internal pure returns (bytes8 value) {
        for (uint256 i; i < 8; ++i) {
            value |= bytes8(bytes1(uint8(sats >> (8 * i)))) >> (8 * i);
        }
    }

    function mintOutput(address to) internal view returns (bytes memory) {
        return abi.encodePacked(bytes8(0), hex"2c6a2a", "TXMINT", locks.mintDomain(), to);
    }

    function lockOutput(bytes32 key, uint64 sats) internal pure returns (bytes memory) {
        return abi.encodePacked(le8(sats), hex"225120", key);
    }

    function inputOf(string memory coin) internal pure returns (bytes memory) {
        return abi.encodePacked(keccak256(bytes(coin)), hex"00000000", hex"00", hex"ffffffff");
    }

    function pays(bytes32 key, uint64 sats, string memory coin, address to) internal view returns (bytes memory) {
        return abi.encodePacked(
            hex"02000000", hex"01", inputOf(coin), hex"02", lockOutput(key, sats), mintOutput(to), hex"00000000"
        );
    }

    mapping(bytes32 => bytes32) internal madeTxid;

    function proofOne(bytes memory raw) internal view returns (bytes memory) {
        bytes32[] memory p = new bytes32[](1);
        bytes32[] memory c = new bytes32[](1);
        p[0] = SIBLING;
        c[0] = madeTxid[keccak256(raw)];
        return abi.encode(p, COINBASE, c);
    }

    function txidOf(bytes memory raw) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(sha256(raw)));
    }

    /// put `raw` in the block the relay vouches for, at index 1 beside the coinbase
    function show(bytes memory raw) internal {
        madeTxid[keccak256(raw)] = sha256(abi.encodePacked(sha256(raw)));
        relay.set(sha256(abi.encodePacked(sha256(abi.encodePacked(SIBLING, txidOf(raw))))));
    }

    /// show `raw` and mint it (this pool has no mint wait)
    function deposit(bytes32 key, bytes memory raw) internal returns (bytes32 id) {
        show(raw);
        id = pool.deposit(key, "", HDR, 1, raw, proofOne(raw), 1, 0);
        relay.setTip(2);
        pool.finalize(id);
    }

    /// reserve `key` for `who` and `ref`, unless it is reserved already
    function reserveFor(bytes32 key, address who, bytes32 ref) internal {
        (address to,) = pool.reservationOf(key);
        if (to != address(0)) return;
        pool.reserve(key, who, ref, address(tac), type(uint256).max);
    }

    function fill(address who, bytes32 key) internal {
        reserveFor(key, who, 0);
        deposit(key, pays(key, SIZE, string(abi.encodePacked("coin", who)), who));
    }

    /// share every maker's part into `seed` and list it
    function listed(bytes32 seed) internal returns (bytes32 key) {
        (key,) = outputKeyOf(seed);
        shareAll(seed, key);
    }

    function refuseShare(bytes32 seed, bytes memory point, bytes memory proof, bytes4 why) internal {
        vm.prank(maker(0));
        vm.expectRevert(why);
        pool.share(seed, point, proof, "", 0);
    }

    // ---- the constructor ----

    function test_a_pool_of_no_satoshis_is_refused() public {
        TaxisLocks l = locksForNext();
        vm.expectRevert(TaxisPool.Zero.selector);
        new TaxisPool(factory, l, 0, makerList(MAKERS), GATE, words(), PER_DAY, 0, 1, terms());
    }

    function test_two_makers_are_the_least_and_sixteen_the_most_a_pool_takes() public {
        require(pool.MAX_MAKERS() == 16 && pool.makerCount() == MAKERS, "the cap, and this pool's makers");
        TaxisPool two = poolOn(locksForNext(), makerList(2));
        require(two.makerCount() == 2, "two are taken");
        TaxisPool full = poolOn(locksForNext(), makerList(16));
        require(full.makerCount() == 16, "sixteen are taken");
        TaxisLocks l = locksForNext();
        vm.expectRevert(TaxisPool.BadMakers.selector);
        poolOn(l, makerList(17));
        l = locksForNext();
        vm.expectRevert(TaxisPool.BadMakers.selector);
        poolOn(l, makerList(1));
    }

    /// the factory finds a token by the parameters it was etched with: the pool must etch and look up with 18
    /// decimals alike, or it makes a second token where one was etched first, or cannot find its own again
    function test_the_token_is_etched_and_looked_up_with_its_own_decimals() public {
        StrictFactory strict = new StrictFactory();
        ICanonicalAssetFactory f = ICanonicalAssetFactory(address(strict));
        // a pool that etches its own token: it is found with 18 decimals, as itself
        TaxisPool fresh = new TaxisPool(f, locksForNext(), SIZE, makerList(MAKERS), GATE, words(), PER_DAY, 0, 1, terms());
        bytes32 id = strict.deriveAssetId(address(fresh), bytes32(0), "txBTC2", 18, bytes32(0));
        require(strict.tokenOf(id, address(fresh), "txBTC2", 18, bytes32(0)) == address(fresh.token()), "found");
        // a pool whose token someone etched first takes that one up
        address next = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        vm.prank(BOB);
        (, address early) = strict.etchCanonical(next, bytes32(0), next, "txBTC2", 18, bytes32(0));
        TaxisPool second = new TaxisPool(f, locksForNext(), SIZE, makerList(MAKERS), GATE, words(), PER_DAY, 0, 1, terms());
        require(address(second) == next && address(second.token()) == early, "taken up");
    }

    // ---- shares ----

    function test_a_share_is_a_compressed_point_of_33_bytes_signed() public {
        bytes32 seed = keccak256("three");
        uint256 d = scalar(seed, 0);
        bytes memory point = pointOf(d);
        bytes memory head = pool.header(seed);
        // one byte more, with a proof over those bytes
        bytes memory longer = bytes.concat(point, hex"00");
        refuseShare(seed, longer, sign(d, challenge(head, maker(0), longer)), TaxisPool.BadShare.selector);
        // a prefix that is neither 2 nor 3, with a proof over those bytes (the same key, signed for)
        bytes1[6] memory prefixes = [bytes1(0x00), 0x01, 0x04, 0x05, 0x06, 0xff];
        for (uint256 i; i < prefixes.length; ++i) {
            bytes memory other = bytes.concat(point);
            other[0] = prefixes[i];
            refuseShare(seed, other, sign(d, challenge(head, maker(0), other)), TaxisPool.BadShare.selector);
        }
        // the right one is taken
        bytes memory proof = sign(d, challenge(head, maker(0), point));
        vm.prank(maker(0));
        pool.share(seed, point, proof, "", 0);
        require(pool.shareCount(seed) == 1, "taken");
    }

    function test_a_proof_is_exactly_64_bytes() public {
        bytes32 seed = keccak256("three");
        (bytes memory point, bytes memory proof) = shareOf(seed, 0);
        refuseShare(seed, point, bytes.concat(proof, hex"00"), TaxisPool.BadShare.selector);
        refuseShare(seed, point, new bytes(0), TaxisPool.BadShare.selector);
        vm.prank(maker(0));
        pool.share(seed, point, proof, "", 0);
        require(pool.shareCount(seed) == 1, "taken");
    }

    function test_a_proof_for_one_parity_is_not_one_for_the_other() public {
        bytes32 seed = keccak256("three");
        (bytes memory point, bytes memory proof) = shareOf(seed, 0);
        bytes memory flipped = bytes.concat(point);
        flipped[0] = point[0] == 0x02 ? bytes1(0x03) : bytes1(0x02);
        refuseShare(seed, flipped, proof, TaxisPool.BadShare.selector);
    }

    /// two makers on one x (a point and its negation too) would add to nothing the pool can use: the second is refused,
    /// whichever slots they hold
    function test_makers_on_one_x_are_refused_in_any_order() public {
        for (uint256 k; k < 6; ++k) {
            bytes32 seed = keccak256(abi.encode("twins", k));
            uint256 first = k % 3;
            uint256 second = (k + 1 + (k / 3)) % 3;
            uint256 d = scalar(seed, first);
            bytes memory point = pointOf(d);
            bytes memory twin = bytes.concat(point);
            if (k % 2 == 1) twin[0] = point[0] == 0x02 ? bytes1(0x03) : bytes1(0x02);
            bytes memory firstProof = sign(d, challenge(pool.header(seed), maker(first), point));
            bytes memory proof = sign(d, challenge(pool.header(seed), maker(second), twin));
            vm.prank(maker(first));
            pool.share(seed, point, firstProof, "", 0);
            vm.prank(maker(second));
            vm.expectRevert(TaxisPool.DuplicateShare.selector);
            pool.share(seed, twin, proof, "", 0);
        }
    }

    function test_locks_whose_key_has_either_parity_list() public {
        (bytes32 evenSeed, bytes32 evenKey) = seedWith(false, 0);
        (bytes32 oddSeed, bytes32 oddKey) = seedWith(true, 0);
        shareAll(evenSeed, evenKey);
        shareAll(oddSeed, oddKey);
        require(pool.outputKeyOf(evenSeed) == evenKey && pool.outputKeyOf(oddSeed) == oddKey, "both listed");
    }

    // ---- deposits ----

    function test_a_deposit_to_a_key_the_pool_never_listed_is_refused_as_such() public {
        bytes32 nobody = keccak256("nobody");
        bytes memory raw = pays(nobody, SIZE, "coin", ALICE);
        show(raw);
        vm.expectRevert(TaxisPool.NotListed.selector);
        pool.deposit(nobody, "", HDR, 1, raw, proofOne(raw), 1, 0);
    }

    function test_the_record_of_a_payment_keeps_what_it_paid() public {
        bytes32 key = listed(keccak256("one"));
        reserveFor(key, ALICE, 0);
        bytes memory raw = pays(key, SIZE, "coin", ALICE);
        bytes32 id = deposit(key, raw);
        (address to, uint64 sats, bytes32 ref) = pool.paymentOf(id);
        require(to == ALICE && sats == SIZE && ref == 0, "the lockful is on record");
    }

    /// the id of a payment is its transaction and its output: two outputs of one transaction that pay one lock are two
    /// payments, of which the lock mints one
    function test_two_outputs_of_one_transaction_are_two_payments() public {
        bytes32 key = listed(keccak256("one"));
        reserveFor(key, ALICE, 0);
        bytes memory raw = abi.encodePacked(
            hex"02000000", hex"01", inputOf("both"), hex"03", lockOutput(key, SIZE), mintOutput(ALICE), lockOutput(key, SIZE), hex"00000000"
        );
        show(raw);
        bytes32 first = pool.deposit(key, "", HDR, 1, raw, proofOne(raw), 1, 0);
        bytes32 second = pool.deposit(key, "", HDR, 1, raw, proofOne(raw), 1, 2);
        require(first != second, "two ids");
        vm.expectRevert(TaxisLocks.AlreadyShown.selector);
        pool.deposit(key, "", HDR, 1, raw, proofOne(raw), 1, 2);
        relay.setTip(2);
        pool.finalize(first);
        vm.expectRevert(TaxisPool.AlreadyMinted.selector);
        pool.finalize(second);
        require(token.balanceOf(ALICE) == LOCKFUL && pool.mintedOn(key) == LOCKFUL, "one mints");
    }

    /// the script of the OP_RETURN starts with 6a: the same bytes after another opcode name no one
    function test_the_memo_is_an_op_return() public {
        bytes32 key = listed(keccak256("one"));
        reserveFor(key, ALICE, 0);
        bytes memory raw = abi.encodePacked(
            hex"02000000", hex"01", inputOf("op"), hex"02", lockOutput(key, SIZE), bytes8(0), hex"2c6b2a", "TXMINT", locks.mintDomain(), ALICE, hex"00000000"
        );
        show(raw);
        vm.expectRevert(TaxisLocks.NoMint.selector);
        pool.deposit(key, "", HDR, 1, raw, proofOne(raw), 1, 0);
    }

    /// `show` is for a lock the caller reserved; a reserver that never reserved a lock cannot show a payment to it
    function test_show_is_for_a_lock_the_caller_reserved() public {
        bytes memory HDR2 = new bytes(80);
        TaxisLocks own = new TaxisLocks(relay, 1, 0, address(this));
        bytes32 key = keccak256("mine");
        locks = own; // the payment names the contract's own reserver
        bytes memory raw = pays(key, SIZE, "coin", ALICE);
        show(raw);
        vm.expectRevert(TaxisLocks.NotReserver.selector);
        own.show(key, "", HDR2, 1, raw, proofOne(raw), 1, 0);
        own.reserve(key);
        (bytes32 id, uint64 sats, address to,,) = own.show(key, "", HDR2, 1, raw, proofOne(raw), 1, 0);
        require(id == keccak256(abi.encode(txidOf(raw), uint256(0))) && sats == SIZE && to == ALICE, "now it shows");
        vm.prank(BOB);
        vm.expectRevert(TaxisLocks.NotReserver.selector);
        own.show(key, "", HDR2, 1, raw, proofOne(raw), 1, 0);
    }


    /// the push says how long the data is: 42 bytes after 6a, or 74, and the script is that length plus two
    function test_the_memo_push_must_say_what_the_script_holds() public {
        bytes32 key = listed(keccak256("one"));
        reserveFor(key, ALICE, 0);
        // a script of 44 bytes whose push says 43 (and 41), and one of 76 bytes whose push says 73 (and 75)
        bytes16 d = locks.mintDomain();
        bytes[4] memory memos = [
            abi.encodePacked(bytes8(0), hex"2c6a2b", "TXMINT", d, ALICE),
            abi.encodePacked(bytes8(0), hex"2c6a29", "TXMINT", d, ALICE),
            abi.encodePacked(bytes8(0), hex"4c6a49", "TXMINT", d, ALICE, keccak256("ref")),
            abi.encodePacked(bytes8(0), hex"4c6a4b", "TXMINT", d, ALICE, keccak256("ref"))
        ];
        for (uint256 i; i < memos.length; ++i) {
            bytes memory raw = abi.encodePacked(
                hex"02000000", hex"01", inputOf(string(abi.encodePacked("push", i))), hex"02", lockOutput(key, SIZE), memos[i], hex"00000000"
            );
            show(raw);
            vm.expectRevert(TaxisLocks.NoMint.selector);
            pool.deposit(key, "", HDR, 1, raw, proofOne(raw), 1, 0);
        }
    }

    // ---- the events a reader follows ----

    function test_the_pool_s_events() public {
        bytes32 seed = keccak256("three");
        (bytes32 key,) = outputKeyOf(seed);
        shareAs(0, seed, 0);
        shareAs(1, seed, 0);
        (bytes memory point, bytes memory proof) = shareOf(seed, 2);
        Wallet memory w = vm.createWallet(scalar(seed, 2));
        vm.expectEmit(true, true, false, true, address(pool));
        emit TaxisPool.Shared(seed, maker(2), bytes32(w.publicKeyX), uint8(point[0]), "ipfs://ciphertext");
        vm.expectEmit(true, true, false, true, address(pool));
        emit TaxisPool.Listed(key, seed);
        vm.prank(maker(2));
        pool.share(seed, point, proof, "ipfs://ciphertext", key);
        vm.expectEmit(true, true, true, true, address(pool));
        emit TaxisPool.Reserved(key, ALICE, 0, address(this), MIN_FEE);
        reserveFor(key, ALICE, 0);
        bytes memory raw = pays(key, SIZE, "coin", ALICE);
        show(raw);
        bytes32 id = keccak256(abi.encode(txidOf(raw), uint256(0)));
        vm.expectEmit(true, true, false, true, address(pool));
        emit TaxisPool.Shown(key, ALICE, id, sha256(abi.encodePacked(sha256(HDR))), 1);
        pool.deposit(key, "", HDR, 1, raw, proofOne(raw), 1, 0);
        relay.setTip(2);
        vm.expectEmit(true, true, false, true, address(pool));
        emit TaxisPool.Deposited(key, ALICE, id, SIZE, bytes32(0));
        pool.finalize(id);
        vm.warp(block.timestamp + 3 days);
        vm.expectEmit(true, true, false, true, address(pool));
        emit TaxisPool.Redeemed(key, ALICE, NEW_KEY);
        vm.prank(ALICE);
        pool.redeem(key, NEW_KEY);
    }
}
/// TaxisLocks on its own: the wait on the confirming block, what a payment's bytes may look like, its events.
contract TaxisLocksMutationGapsTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    address constant ALICE = address(0xa11ce);
    address constant BOB = address(0xb0b);

    AnyBlock relay;
    TaxisLocks locks;

    function setUp() public {
        relay = new AnyBlock();
        locks = new TaxisLocks(relay, 1, 0, address(0));
    }

    function le64(uint64 v) internal pure returns (bytes8 out) {
        for (uint256 i; i < 8; ++i) {
            out |= bytes8(bytes1(uint8(v >> (8 * i)))) >> (8 * i);
        }
    }

    function input(bytes memory scriptLen, uint256 scriptBytes) internal pure returns (bytes memory) {
        return abi.encodePacked(keccak256("coin"), hex"00000000", scriptLen, new bytes(scriptBytes), hex"ffffffff");
    }

    /// a payment of `sats` to a taproot key, with the given input count and inputs
    function build(bytes memory inputCount, bytes memory inputs, bytes32 key, uint64 sats)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(hex"02000000", inputCount, inputs, hex"01", le64(sats), hex"225120", key, hex"00000000");
    }

    bytes constant COINBASE = hex"01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0451010151ffffffff0100f2052a01000000015100000000";
    bytes32 immutable SIBLING = sha256(abi.encodePacked(sha256(COINBASE)));

    mapping(bytes32 => bytes32) internal madeTxid;

    function proofOne(bytes memory raw) internal view returns (bytes memory) {
        bytes32[] memory p = new bytes32[](1);
        bytes32[] memory c = new bytes32[](1);
        p[0] = SIBLING;
        c[0] = madeTxid[keccak256(raw)];
        return abi.encode(p, COINBASE, c);
    }

    function rootOf(bytes memory raw) internal view returns (bytes32) {
        return sha256(abi.encodePacked(sha256(abi.encodePacked(SIBLING, sha256(abi.encodePacked(sha256(raw)))))));
    }

    /// put `raw` in the block the relay vouches for, at index 1 beside the coinbase
    function show(bytes memory raw) internal {
        madeTxid[keccak256(raw)] = sha256(abi.encodePacked(sha256(raw)));
        relay.set(rootOf(raw));
    }

    function reserve(TaxisLocks on, bytes32 key) internal {
        vm.prank(ALICE);
        on.reserve(key);
    }

    function claim(TaxisLocks on, bytes32 key, bytes memory raw, uint256 vout) internal {
        show(raw);
        vm.prank(ALICE);
        on.claim(key, "", "", 1, raw, proofOne(raw), 1, vout);
    }

    function satsOf(bytes32 key) internal view returns (uint64 sats) {
        (, sats,,,) = locks.locks(key);
    }

    // ---- what a payment's bytes may look like ----

    /// a script length of 253 to 65535 is 0xfd and two bytes; one of 65536 or more is 0xfe and four bytes
    function test_input_scripts_of_any_length_are_skipped() public {
        bytes32 a = keccak256("a");
        bytes32 b = keccak256("b");
        reserve(locks, a);
        reserve(locks, b);
        claim(locks, a, build(hex"01", input(hex"fdfd00", 253), a, 12345), 0);
        require(satsOf(a) == 12345, "a script of 253 bytes");
        claim(locks, b, build(hex"01", input(hex"fe00000100", 65536), b, 777), 0);
        require(satsOf(b) == 777, "a script of 65536 bytes");
    }

    function test_two_hundred_fifty_three_inputs_are_counted() public {
        bytes32 key = keccak256("many inputs");
        reserve(locks, key);
        bytes memory inputs;
        for (uint256 i; i < 253; ++i) {
            inputs = bytes.concat(inputs, input(hex"00", 0));
        }
        claim(locks, key, build(hex"fdfd00", inputs, key, 4242), 0);
        require(satsOf(key) == 4242, "counted");
    }

    function test_a_nine_byte_length_is_refused() public {
        bytes32 key = keccak256("nine");
        reserve(locks, key);
        bytes memory raw = build(hex"01", input(hex"ff0000000000000000", 0), key, 1);
        show(raw);
        vm.prank(ALICE);
        vm.expectRevert(TaxisLocks.BadTx.selector);
        locks.claim(key, "", "", 1, raw, proofOne(raw), 1, 0);
    }

    function test_the_output_must_be_a_34_byte_taproot_script() public {
        bytes32 key = keccak256("script");
        reserve(locks, key);
        // the right prefix and key, one byte longer
        bytes memory longer = abi.encodePacked(
            hex"02000000", hex"01", input(hex"00", 0), hex"01", le64(10_000), hex"23", hex"5120", key, hex"51", hex"00000000"
        );
        show(longer);
        vm.prank(ALICE);
        vm.expectRevert(TaxisLocks.NotPaid.selector);
        locks.claim(key, "", "", 1, longer, proofOne(longer), 1, 0);
        // a taproot-looking script of another version: OP_0 PUSH32, a P2WSH output, is not a payment to the key
        bytes memory wsh = abi.encodePacked(
            hex"02000000", hex"01", input(hex"00", 0), hex"01", le64(10_000), hex"22", hex"0020", key, hex"00000000"
        );
        show(wsh);
        vm.prank(ALICE);
        vm.expectRevert(TaxisLocks.NotPaid.selector);
        locks.claim(key, "", "", 1, wsh, proofOne(wsh), 1, 0);
        // an output past the last one
        bytes memory raw = build(hex"01", input(hex"00", 0), key, 10_000);
        show(raw);
        vm.prank(ALICE);
        vm.expectRevert(TaxisLocks.NotPaid.selector);
        locks.claim(key, "", "", 1, raw, proofOne(raw), 1, 1);
        claim(locks, key, raw, 0);
        require(satsOf(key) == 10_000, "the exact one");
    }

    function test_a_transaction_over_64_bytes_is_judged_by_its_path_not_its_size() public {
        bytes32 key = keccak256("small");
        reserve(locks, key);
        relay.set(bytes32(uint256(1)));
        vm.prank(ALICE);
        vm.expectRevert(TaxisLocks.BadTx.selector);
        locks.claim(key, "", "", 1, new bytes(64), proofOne(new bytes(64)), 1, 0);
        vm.prank(ALICE);
        vm.expectRevert(TaxisLocks.NotInBlock.selector);
        locks.claim(key, "", "", 1, new bytes(65), proofOne(new bytes(65)), 1, 0);
    }

    // ---- depth and wait ----

    function header(uint256 i) internal pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encode("a", i)), keccak256(abi.encode("b", i)), bytes16(0));
    }

    function hashOf(uint256 i) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(sha256(header(i))));
    }

    /// two blocks on the payment's, headers[160:240] being the second: only that one's time on the chain counts
    function test_the_wait_is_on_the_confirming_block() public {
        TaxisLocks slow = new TaxisLocks(relay, 2, 10, address(0));
        bytes32 key = keccak256("slow");
        reserve(slow, key);
        bytes memory raw = build(hex"01", input(hex"00", 0), key, 10_000);
        show(raw);
        bytes memory headers = abi.encodePacked(header(0), header(1), header(2));
        relay.setSince(hashOf(2), 100);
        vm.roll(109);
        vm.prank(ALICE);
        vm.expectRevert(TaxisLocks.TooSoon.selector);
        slow.claim(key, "", headers, 1, raw, proofOne(raw), 1, 0);
        vm.roll(110);
        vm.prank(ALICE);
        slow.claim(key, "", headers, 1, raw, proofOne(raw), 1, 0);
        (, uint64 sats,,,) = slow.locks(key);
        require(sats == 10_000, "claimed once it waited");
    }

    function test_blocks_below_the_confirming_one_do_not_stand_in_for_it() public {
        TaxisLocks slow = new TaxisLocks(relay, 2, 10, address(0));
        bytes32 key = keccak256("slow");
        reserve(slow, key);
        bytes memory raw = build(hex"01", input(hex"00", 0), key, 10_000);
        show(raw);
        bytes memory headers = abi.encodePacked(header(0), header(1), header(2));
        relay.setSince(hashOf(0), 1);
        relay.setSince(hashOf(1), 1);
        relay.setSince(hashOf(2), 0);
        vm.roll(10_000);
        vm.prank(ALICE);
        vm.expectRevert(TaxisLocks.TooSoon.selector);
        slow.claim(key, "", headers, 1, raw, proofOne(raw), 1, 0);
    }

    /// a claim extends the relay with `newHeaders`, the ones it was given for that, and only when there are some
    function test_a_claim_extends_the_relay_with_its_new_headers() public {
        RecordingRelay rec = new RecordingRelay();
        TaxisLocks on = new TaxisLocks(rec, 1, 0, address(0));
        bytes32 key = keccak256("extend");
        reserve(on, key);
        bytes memory raw = build(hex"01", input(hex"00", 0), key, 10_000);
        show(raw);
        rec.set(rootOf(raw));
        vm.prank(ALICE);
        on.claim(key, hex"aa55", hex"0102", 1, raw, proofOne(raw), 1, 0);
        require(rec.advanced() == 1 && rec.lastAdvance() == keccak256(hex"aa55"), "advanced with the new headers");
    }

    // ---- events ----

    function test_the_locks_events() public {
        bytes32 key = keccak256("events");
        vm.expectEmit(true, true, false, true, address(locks));
        emit TaxisLocks.Published(key, BOB, hex"01", hex"0203", "ipfs://ciphertext");
        vm.prank(BOB);
        locks.publish(key, hex"01", hex"0203", "ipfs://ciphertext");

        vm.expectEmit(true, true, false, true, address(locks));
        emit TaxisLocks.Reserved(key, ALICE);
        reserve(locks, key);

        bytes memory raw = build(hex"01", input(hex"00", 0), key, 10_000);
        show(raw);
        vm.expectEmit(true, true, false, true, address(locks));
        emit TaxisLocks.Claimed(key, ALICE, 10_000, sha256(abi.encodePacked(sha256(raw))), 1);
        vm.prank(ALICE);
        locks.claim(key, "", "", 1, raw, proofOne(raw), 1, 0);

        vm.expectEmit(true, true, true, true, address(locks));
        emit TaxisLocks.Transferred(key, ALICE, BOB);
        vm.prank(ALICE);
        locks.transfer(key, BOB);

        vm.expectEmit(true, true, false, true, address(locks));
        emit TaxisLocks.Burned(key, BOB, bytes32(uint256(7)), 10_000);
        vm.prank(BOB);
        locks.burn(key, bytes32(uint256(7)));
    }

}

/// Secp256k1 reached directly
contract CurveGapsTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    CurveHarness h;

    function setUp() public {
        h = new CurveHarness();
    }

    function test_a_whole_point_is_compared_and_only_below_the_order() public {
        uint256 n = Secp256k1.N;
        Wallet memory w = vm.createWallet(5);
        require(h.isMulG(w.publicKeyX, w.publicKeyY, 5), "5G is 5G");
        require(!h.isMulG(w.publicKeyX, w.publicKeyY, 6), "not 6G");
        // the same scalar at n + 5 is not a scalar the tweak can be
        require(!h.isMulG(w.publicKeyX, w.publicKeyY, n + 5), "t below n");
        // the other point at this x
        require(!h.isMulG(w.publicKeyX, Secp256k1.P - w.publicKeyY, 5), "the negation");
        // a point whose x is the order itself: ecrecover has no answer for it (r must be below n), which must not read as equal
        uint256 yn = h.lift(n, false);
        require(!h.isMulG(n, yn, 5), "an x at the order is no t*G");
        require(!h.isMulG(n, yn, 1), "an x at the order is no t*G, any t");
    }

    /// A coordinate at or above the field's prime is no coordinate: y + P is the same point to the curve equation. (x, 1) is
    /// on the curve (x is the cube root of -6 mod P, found with x = (y^2 - 7)^(1/3 mod (P-1)/3)), and its alias
    /// y = P + 1 still fits 256 bits. The scalar of that point is unknown, so what this pins is the guard, not the answer
    /// ecrecover would give for a point whose scalar one knew.
    function test_a_coordinate_past_the_prime_is_refused() public {
        uint256 p = Secp256k1.P;
        uint256 x = 0x1fe1e5ef3fceb5c135ab7741333ce5a6e80d68167653f6b2b24bcbcfaaaff507;
        uint256 y = 1;
        uint256 alias_ = y + p;
        require(mulmod(y, y, p) == addmod(mulmod(mulmod(x, x, p), x, p), 7, p), "the point is on the curve");
        require(mulmod(alias_, alias_, p) == addmod(mulmod(mulmod(x, x, p), x, p), 7, p), "and so is its alias");
        require(alias_ >= p && alias_ > y, "the alias is out of the field");
        for (uint256 t = 1; t <= 4; ++t) {
            require(!h.isMulG(x, alias_, t), "out of the field is refused");
        }
        // the largest value there is
        require(!h.isMulG(x, type(uint256).max, 1), "y at 2^256 - 1");
        require(!h.isMulG(x, p, 1), "y at the prime");
        // a real point is still taken
        Wallet memory w = vm.createWallet(5);
        require(w.publicKeyY < p && h.isMulG(w.publicKeyX, w.publicKeyY, 5), "in the field it holds");
    }

    /// the sum of two points on one x is a doubling or the point at infinity, neither of which the formula gives
    function test_adding_two_points_on_one_x_is_refused() public {
        Wallet memory w = vm.createWallet(5);
        (uint256 x, uint256 y) = h.add(w.publicKeyX, w.publicKeyY, vm.createWallet(7).publicKeyX, vm.createWallet(7).publicKeyY);
        require(x != 0 && y != 0, "two points on two x add");
        vm.expectRevert(Secp256k1.BadPoint.selector);
        h.add(w.publicKeyX, w.publicKeyY, w.publicKeyX, w.publicKeyY);
        uint256 negY = Secp256k1.P - w.publicKeyY;
        vm.expectRevert(Secp256k1.BadPoint.selector);
        h.add(w.publicKeyX, w.publicKeyY, w.publicKeyX, negY);
    }

    /// addAny doubles a point added to itself, gives infinity for a point and its negation, and treats infinity as zero: so a partial sum of
    /// a seed's shares that lands on one x no longer ends the listing
    function test_addAny_doubles_and_meets_infinity() public {
        Wallet memory a = vm.createWallet(5);
        Wallet memory b = vm.createWallet(7);
        (uint256 x, uint256 y, bool inf) = h.addAny(a.publicKeyX, a.publicKeyY, false, a.publicKeyX, a.publicKeyY);
        require(!inf && h.isMulG(x, y, 10), "5G + 5G = 10G");
        (x, y, inf) = h.addAny(a.publicKeyX, a.publicKeyY, false, b.publicKeyX, b.publicKeyY);
        require(!inf && h.isMulG(x, y, 12), "5G + 7G = 12G");
        (,, inf) = h.addAny(a.publicKeyX, a.publicKeyY, false, a.publicKeyX, Secp256k1.P - a.publicKeyY);
        require(inf, "P + (-P) is infinity");
        (x, y, inf) = h.addAny(0, 0, true, b.publicKeyX, b.publicKeyY);
        require(!inf && x == b.publicKeyX && y == b.publicKeyY, "infinity + P = P");
        // the doubling of a doubling, against the scalar
        (x, y,) = h.addAny(x, y, false, x, y);
        require(h.isMulG(x, y, 14), "7G + 7G = 14G");
    }

    /// a key of zero, or at or above the order, is refused as a verdict, not by a revert
    function test_a_proof_by_an_unusable_key_is_false_not_a_revert() public view {
        bytes memory zeros = new bytes(64);
        require(!h.verify(0, bytes32(0), zeros), "zero");
        // n + 1 is not the x of any point; the check on the key comes first
        require(!h.verify(Secp256k1.N + 1, bytes32(0), zeros), "at or above n");
    }

    /// a key below the order that is no point's x is a revert, as for a share: the pool tells the maker which it is
    function test_a_proof_by_a_key_off_the_curve_reverts() public {
        vm.expectRevert(Secp256k1.NotOnCurve.selector);
        h.verify(5, bytes32(0), new bytes(64));
    }

    /// x = P + 1 is a field element once reduced (1 is on the curve), but it is not below the field
    function test_an_x_at_or_above_the_field_is_not_on_the_curve() public {
        h.lift(1, false);
        vm.expectRevert(Secp256k1.NotOnCurve.selector);
        h.lift(Secp256k1.P + 1, false);
    }
}
