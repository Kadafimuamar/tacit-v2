// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {TaxisLocks, IBitcoinHeaderRelay} from "../src/TaxisLocks.sol";
import {ForkGuard} from "../src/ForkGuard.sol";
import {TaxisPool, ICanonicalAssetFactory, FeeTerms} from "../src/TaxisPool.sol";
import {Secp256k1} from "../src/Secp256k1.sol";

interface Vm {
    function prank(address) external;
    function expectRevert(bytes4) external;
    function expectRevert() external;
    function getNonce(address) external view returns (uint64);
    function computeCreateAddress(address, uint256) external pure returns (address);
    function createWallet(uint256) external returns (Wallet memory);
    function load(address, bytes32) external view returns (bytes32);
    function warp(uint256) external;
    function etch(address, bytes calldata) external;
}

interface ChainVm {
    function chainId(uint256) external;
}

struct Wallet {
    address addr;
    uint256 publicKeyX;
    uint256 publicKeyY;
    uint256 privateKey;
}

interface IToken {
    function MINTER() external view returns (address);
    function decimals() external view returns (uint8);
    function symbol() external view returns (string memory);
    function totalSupply() external view returns (uint256);
    function balanceOf(address) external view returns (uint256);
    function transfer(address, uint256) external returns (bool);
    function mint(address, uint256) external;
    function burn(address, uint256) external;
}

/// stands in for the canonical factory and its token; with `--fork-url <mainnet>` the deployed ones are used instead
contract StandInToken {
    address public immutable MINTER;
    uint8 public constant decimals = 18;
    string public symbol;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    constructor(address minter, string memory symbol_) {
        MINTER = minter;
        symbol = symbol_;
    }

    function mint(address to, uint256 amount) external {
        require(msg.sender == MINTER);
        totalSupply += amount;
        balanceOf[to] += amount;
    }

    function burn(address from, uint256 amount) external {
        require(msg.sender == MINTER);
        balanceOf[from] -= amount;
        totalSupply -= amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// stands in for TAC: balances and allowances as any ERC-20 keeps them
contract StandInTac {
    string public constant symbol = "TAC";
    uint8 public constant decimals = 18;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function give(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract StandInFactory {
    mapping(bytes32 => address) made;

    function deriveAssetId(address etcher, bytes32 salt, string calldata symbol, uint8 decimals, bytes32 cid)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(etcher, salt, symbol, decimals, cid));
    }

    function tokenOf(bytes32 id, address minter, string calldata, uint8, bytes32) external view returns (address) {
        return made[keccak256(abi.encode(id, minter))];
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
        bytes32 slot = keccak256(abi.encode(id, minter));
        require(made[slot] == address(0));
        made[slot] = token = address(new StandInToken(minter, symbol));
    }
}

/// stands in for the header chain: it vouches for whatever block the test last set, at the tip the test last set
/// a stand-in for a locks contract: it names its reserver, and says which kind of output it reads
contract StandInLocks {
    address public immutable RESERVER;
    bytes2 public immutable PROGRAM;

    constructor(address reserver, bytes2 program) {
        RESERVER = reserver;
        PROGRAM = program;
    }
}

contract AnyBlock is IBitcoinHeaderRelay {
    bytes32 public root;
    uint256 public tipHeight;

    function set(bytes32 root_) external {
        root = root_;
    }

    function setTip(uint256 height) external {
        tipHeight = height;
    }

    /// the timestamp in the tip's header: the current time, unless a test sets it
    bool public stamped;
    uint32 public stamp;

    function setTipTime(uint32 t) external {
        stamped = true;
        stamp = t;
    }

    function tip() external pure returns (bytes32) {
        return bytes32(uint256(1));
    }

    /// `canonicalSince`: block 1 for every block, unless a test says otherwise
    mapping(bytes32 => uint256) sinceOf;
    mapping(bytes32 => bool) sinceSet;

    function setSince(bytes32 blockHash, uint256 since) external {
        sinceSet[blockHash] = true;
        sinceOf[blockHash] = since;
    }

    function canonicalSince(bytes32 blockHash) external view returns (uint256) {
        return sinceSet[blockHash] ? sinceOf[blockHash] : 1;
    }

    function blockTimestamp(bytes32) external view returns (uint32) {
        return stamped ? stamp : uint32(block.timestamp);
    }

    function advanceTip(bytes calldata) external {}

    function verifyBlock(bytes calldata, uint256, uint256) external view returns (bytes32) {
        return root;
    }
}

/// The pool with the fork guard on, as on Ethereum mainnet, and no fork proof recorded.
contract GuardedTaxisPool is TaxisPool {
    constructor(
        ICanonicalAssetFactory factory_,
        TaxisLocks locks_,
        uint64 size_,
        address[] memory makers_,
        uint256 gateVkey_,
        uint64[9] memory words_,
        uint256 perDay_,
        uint256 mintWait_,
        uint256 mintConfirmations_,
        FeeTerms memory fees_
    ) TaxisPool(factory_, locks_, size_, makers_, gateVkey_, words_, perDay_, mintWait_, mintConfirmations_, fees_) {}

    function _guarded() internal pure override returns (bool) {
        return true;
    }
}

/// Payments here are built by hand, each alone in its block; TaxisLocks.t.sol checks the parsing and the merkle path
/// against a real signet transaction.
contract TaxisPoolTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    uint64 constant SIZE = 10_000;
    /// what one lock mints: 10,000 sats in 18 decimals
    uint256 constant LOCKFUL = 1e14;
    address constant FACTORY = 0x0000000042c2D57499Df64BAF81bfA2C6E100535;
    address constant ALICE = address(0xa11ce);
    address constant BOB = address(0xb0b);
    uint256 constant N = Secp256k1.N;
    uint256 constant GATE = 0x00aa5d8bcd46ce0ea2d0a1b3ba1c4b1e16d6a3f2e3c7d0c2d0b1a3e1f2c3d4e5;
    uint256 constant MAKERS = 3;
    /// a date far ahead, which tests warp to (the pool has no dates), and the daily cap, as deployed here
    uint256 constant LATE = 1_861_920_000; // 2029-01-01
    uint256 constant PER_DAY = 2;
    uint96 constant MIN_FEE = 2e18;
    uint32 constant DOUBLING = 1 days;
    uint32 constant STEP = 6 hours;
    StandInTac tac;

    function terms() internal view returns (FeeTerms memory) {
        return FeeTerms(address(tac), MIN_FEE, DOUBLING, STEP);
    }
    bytes32 constant SEED_ONE = keccak256("seed one");
    bytes32 constant SEED_TWO = keccak256("seed two");
    /// the output keys the shares of SEED_ONE and SEED_TWO add up to
    bytes32 ONE;
    bytes32 TWO;
    /// the redeem key of the gate core's tests (`taxis/gate/core/tests/burn.rs`): an x-only key on the curve
    bytes32 constant NEW_KEY = 0x5560d779699793a271c114db0e356f47c25d778e3d3fd6587814c4c9340c98d3;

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
        pool = deployPool(makerList());
        tac.approve(address(pool), type(uint256).max);
        locks = pool.locks();
        token = IToken(address(pool.token()));
        ONE = outputKey(SEED_ONE);
        TWO = outputKey(SEED_TWO);
        // the last maker's share lists the first lock; the second is listed apart, by anyone
        shareAll(SEED_ONE, ONE);
        shareAll(SEED_TWO, 0);
        pool.list(SEED_TWO, TWO);
    }

    // ---- makers and shares, made here with the cheatcode's own scalar multiplication ----

    function maker(uint256 i) internal pure returns (address) {
        return address(uint160(0xa0 + i));
    }

    function makerList() internal pure returns (address[] memory m) {
        m = new address[](MAKERS);
        for (uint256 i; i < MAKERS; ++i) {
            m[i] = maker(i);
        }
    }

    /// TOY-sized encoder words, in `file::write_header` order: unknowns, n, k1, k2, jq, jr, k, d_r, g
    function words() internal pure returns (uint64[9] memory) {
        return [uint64(100), 128, 8, 8, 3, 1, 1, 64, 64];
    }

    /// a locks contract on which only the next contract this test makes may reserve: one confirmation, no wait
    function locksForNext() internal returns (TaxisLocks) {
        address next = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        return new TaxisLocks(relay, 1, 0, next);
    }

    /// seconds between showing and minting, in this suite's pool
    function mintWait() internal pure virtual returns (uint256) {
        return 0;
    }

    function poolOn(TaxisLocks l, address[] memory m) internal returns (TaxisPool) {
        return new TaxisPool(factory, l, SIZE, m, GATE, words(), PER_DAY, mintWait(), 1, terms());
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

    /// what a share's proof signs: the header, the maker that sends it and the point
    function challenge(bytes memory head, address by, bytes memory point) internal pure returns (bytes32) {
        return sha256(abi.encodePacked("tacit-taxis/share/v2", head, by, point));
    }

    /// the share maker i puts into `seed`: its point, and its proof over this pool's header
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

    /// x(lift_x(P) + H_TapTweak(x(P))·G) for P the sum of the shares' points, by scalars alone
    function outputKey(bytes32 seed) internal returns (bytes32) {
        uint256 sum;
        for (uint256 i; i < MAKERS; ++i) {
            sum = addmod(sum, scalar(seed, i), N);
        }
        Wallet memory p = vm.createWallet(sum);
        if (p.publicKeyY & 1 == 1) sum = N - sum;
        uint256 t = uint256(Secp256k1.tagged("TapTweak", abi.encodePacked(p.publicKeyX)));
        return bytes32(vm.createWallet(addmod(sum, t, N)).publicKeyX);
    }

    function internalKey(bytes32 seed) internal returns (bytes32) {
        uint256 sum;
        for (uint256 i; i < MAKERS; ++i) {
            sum = addmod(sum, scalar(seed, i), N);
        }
        return bytes32(vm.createWallet(sum).publicKeyX);
    }

    /// the sats in a payment's output, little-endian
    function le8(uint64 sats) internal pure returns (bytes8 value) {
        for (uint256 i; i < 8; ++i) {
            value |= bytes8(bytes1(uint8(sats >> (8 * i)))) >> (8 * i);
        }
    }

    /// the OP_RETURN output that names who a payment is for: 6a, a push of 42 bytes, TXMINT, the 16 bytes of `mintDomain()` and the account
    function mintOutput(address to) internal view returns (bytes memory) {
        return abi.encodePacked(bytes8(0), hex"2c6a2a", "TXMINT", locks.mintDomain(), to);
    }

    /// the same, with a 32 byte reference after the account (a push of 74 bytes)
    function mintOutputRef(address to, bytes32 ref) internal view returns (bytes memory) {
        return abi.encodePacked(bytes8(0), hex"4c6a4a", "TXMINT", locks.mintDomain(), to, ref);
    }

    function lockOutput(bytes32 key, uint64 sats) internal pure returns (bytes memory) {
        return abi.encodePacked(le8(sats), hex"225120", key);
    }

    function inputOf(string memory coin) internal pure returns (bytes memory) {
        return abi.encodePacked(keccak256(bytes(coin)), hex"00000000", hex"00", hex"ffffffff");
    }

    /// a payment of `sats` to the taproot key, from the coin named `coin`, naming `to` in its OP_RETURN (output 1)
    function pays(bytes32 key, uint64 sats, string memory coin, address to) internal view returns (bytes memory) {
        return abi.encodePacked(
            hex"02000000", hex"01", inputOf(coin), hex"02", lockOutput(key, sats), mintOutput(to), hex"00000000"
        );
    }

    /// the payment's neighbour in the block's tree: the first transaction, a coinbase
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

    function txidOf(bytes memory raw) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(sha256(raw)));
    }

    /// put `raw` in the block the relay vouches for, at index 1 beside the coinbase
    function show(bytes memory raw) internal {
        madeTxid[keccak256(raw)] = sha256(abi.encodePacked(sha256(raw)));
        relay.set(sha256(abi.encodePacked(sha256(abi.encodePacked(SIBLING, txidOf(raw))))));
    }

    function send(bytes32 key, bytes memory raw) internal returns (bytes32) {
        return sendAt(key, raw, relay.tipHeight() + 1);
    }

    /// show `raw`, mined at `height`, to the pool
    function sendAt(bytes32 key, bytes memory raw, uint256 height) internal returns (bytes32) {
        return pool.deposit(key, "", HDR, height, raw, proofOne(raw), 1, 0);
    }

    /// finalize, with the relay's tip deep enough for the payment
    function mintIt(bytes32 id) internal {
        deepen(id);
        pool.finalize(id);
    }

    function deepen(bytes32 id) internal {
        (,, uint64 height,,,,) = pool.pendingOf(id);
        if (relay.tipHeight() < uint256(height) + 1) relay.setTip(uint256(height) + 1);
    }

    /// show `raw` and finalize it
    function deposit(bytes32 key, bytes memory raw) internal returns (bytes32 id) {
        show(raw);
        id = send(key, raw);
        mintIt(id);
    }

    function refused(bytes32 key, bytes memory raw, bytes4 why) internal {
        show(raw);
        uint256 height = relay.tipHeight() + 1;
        vm.expectRevert(why);
        sendAt(key, raw, height);
    }

    /// pay `key` a lock's worth, naming `who`, and show it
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

    /// past the wait after a lock's last deposit
    function matured() internal {
        vm.warp(block.timestamp + 3 days);
    }

    /// the script `taxis/tests/pay.rs` builds, byte for byte: what a wallet puts in the payment
    function test_the_mint_script_bytes() public view {
        require(
            locks.mintDomain() == bytes16(sha256(abi.encodePacked("tacit-taxis/mint", bytes8(uint64(31337)), address(pool)))),
            "chain id big-endian, then the pool"
        );
        bytes16 d = locks.mintDomain();
        bytes memory out = mintOutput(ALICE);
        // value (8 bytes), script length, the script
        require(
            keccak256(out) == keccak256(abi.encodePacked(bytes8(0), hex"2c", hex"6a2a54584d494e54", d, hex"00000000000000000000000000000000000a11ce")),
            "no reference"
        );
        bytes memory withRef = mintOutputRef(ALICE, bytes32(hex"1111111111111111111111111111111111111111111111111111111111111111"));
        require(
            keccak256(withRef) == keccak256(abi.encodePacked(bytes8(0), hex"4c", hex"6a4a54584d494e54", d, hex"00000000000000000000000000000000000a11ce", bytes32(hex"1111111111111111111111111111111111111111111111111111111111111111"))),
            "with one"
        );
    }

    function test_a_payment_mints_to_the_account_it_names() public {
        reserveFor(ONE, ALICE, 0);
        bytes memory raw = pays(ONE, SIZE, "coin", ALICE);
        show(raw);
        // anyone may send the proof, and it still mints to the account the payment names
        vm.prank(BOB);
        bytes32 returned = pool.deposit(ONE, "", HDR, 1, raw, proofOne(raw), 1, 0);
        require(token.totalSupply() == 0 && pool.mintedOn(ONE) == 0, "shown, not yet minted");
        vm.prank(BOB);
        relay.setTip(2);
        pool.finalize(returned);
        require(
            token.balanceOf(ALICE) == LOCKFUL && token.balanceOf(BOB) == 0 && token.totalSupply() == LOCKFUL, "minted"
        );
        require(pool.mintedOn(ONE) == LOCKFUL, "recorded on the lock");
        bytes32 id = keccak256(abi.encode(txidOf(raw), uint256(0)));
        // the id deposit returns is the one the record is kept under (TaxisAdapter settles by it)
        require(returned == id, "deposit returns the payment's id");
        (address to, uint64 sats, bytes32 ref) = pool.paymentOf(id);
        require(to == ALICE && sats == SIZE && ref == 0, "the payment's record");
        require(locks.shown(id), "shown");
    }

    /// whoever sees a payment can send it, never redirect it
    function test_a_front_runner_gets_nothing_from_a_payment_he_shows() public {
        reserveFor(ONE, ALICE, 0);
        bytes memory hers = pays(ONE, SIZE, "her coin", ALICE);
        show(hers);
        vm.prank(BOB);
        bytes32 id = pool.deposit(ONE, "", HDR, 1, hers, proofOne(hers), 1, 0);
        vm.prank(BOB);
        relay.setTip(2);
        pool.finalize(id);
        require(token.balanceOf(BOB) == 0 && token.balanceOf(ALICE) == LOCKFUL, "hers");
        // a payment of his own mints for him, and costs him the coin
        fill(BOB, TWO);
        require(token.balanceOf(BOB) == LOCKFUL, "his own");
    }

    function test_a_payment_names_one_account_or_mints_nothing() public {
        reserveFor(ONE, ALICE, 0);
        // no OP_RETURN
        bytes memory bare = abi.encodePacked(hex"02000000", hex"01", inputOf("bare"), hex"01", lockOutput(ONE, SIZE), hex"00000000");
        refused(ONE, bare, TaxisLocks.NoMint.selector);
        // a zero account
        refused(ONE, pays(ONE, SIZE, "zero", address(0)), TaxisLocks.NoMint.selector);
        // two of them: which is meant?
        bytes memory twice = abi.encodePacked(
            hex"02000000", hex"01", inputOf("twice"), hex"03", lockOutput(ONE, SIZE), mintOutput(ALICE), mintOutput(BOB), hex"00000000"
        );
        refused(ONE, twice, TaxisLocks.NoMint.selector);
        // another tag, or the wrong length of push
        bytes memory otherTag = abi.encodePacked(
            hex"02000000", hex"01", inputOf("tag"), hex"02", lockOutput(ONE, SIZE), bytes8(0), hex"2c6a2a", "TXMINU", locks.mintDomain(), ALICE, hex"00000000"
        );
        refused(ONE, otherTag, TaxisLocks.NoMint.selector);
        bytes memory shortPush = abi.encodePacked(
            hex"02000000", hex"01", inputOf("short"), hex"02", lockOutput(ONE, SIZE), bytes8(0), hex"2b6a29", "TXMINT", locks.mintDomain(), bytes19(bytes20(ALICE)), hex"00000000"
        );
        refused(ONE, shortPush, TaxisLocks.NoMint.selector);
        require(token.totalSupply() == 0, "nothing minted");
        // a payment that does name one still mints, the OP_RETURN before the lock output as well as after it
        bytes memory first = abi.encodePacked(
            hex"02000000", hex"01", inputOf("first"), hex"02", mintOutput(ALICE), lockOutput(ONE, SIZE), hex"00000000"
        );
        show(first);
        mintIt(pool.deposit(ONE, "", HDR, 1, first, proofOne(first), 1, 1));
        require(token.balanceOf(ALICE) == LOCKFUL, "output 1 pays the lock");
    }

    function test_a_payment_is_for_one_pool_on_one_chain() public {
        reserveFor(ONE, ALICE, 0);
        bytes memory raw = pays(ONE, SIZE, "one coin", ALICE);
        bytes16 here = locks.mintDomain();
        // two outputs with the tag, one of them this pool's
        bytes memory both = abi.encodePacked(
            hex"02000000", hex"01", inputOf("both"), hex"03", lockOutput(ONE, SIZE), mintOutput(ALICE),
            bytes8(0), hex"2c6a2a", "TXMINT", ~here, ALICE, hex"00000000"
        );
        refused(ONE, both, TaxisLocks.NoMint.selector);
        deposit(ONE, raw);
        // another pool listing the same key, same makers and same scalars
        pool = deployPool(makerList());
        tac.approve(address(pool), type(uint256).max);
        locks = pool.locks();
        token = IToken(address(pool.token()));
        shareAll(SEED_ONE, ONE);
        reserveFor(ONE, ALICE, 0);
        require(locks.mintDomain() != here, "each pool its own");
        refused(ONE, raw, TaxisLocks.NoMint.selector);
        // and the same pool under another chain id
        bytes memory mine = pays(ONE, SIZE, "another coin", ALICE);
        ChainVm(address(vm)).chainId(31338);
        refused(ONE, mine, TaxisLocks.NoMint.selector);
        ChainVm(address(vm)).chainId(31337);
        deposit(ONE, mine);
    }

    function test_a_reference_in_the_payment_is_kept() public {
        reserveFor(ONE, BOB, keccak256("intent"));
        bytes memory raw = abi.encodePacked(
            hex"02000000", hex"01", inputOf("ref"), hex"02", lockOutput(ONE, SIZE), mintOutputRef(BOB, keccak256("intent")), hex"00000000"
        );
        deposit(ONE, raw);
        bytes32 id = keccak256(abi.encode(txidOf(raw), uint256(0)));
        (address to,, bytes32 ref) = pool.paymentOf(id);
        require(to == BOB && ref == keccak256("intent") && token.balanceOf(BOB) == LOCKFUL, "kept");
    }

    function test_a_payment_is_shown_once() public {
        reserveFor(ONE, ALICE, 0);
        bytes memory raw = pays(ONE, SIZE, "coin", ALICE);
        show(raw);
        bytes32 id = send(ONE, raw);
        vm.expectRevert(TaxisLocks.AlreadyShown.selector);
        sendAt(ONE, raw, 1);
        mintIt(id);
        refused(ONE, raw, TaxisPool.AlreadyMinted.selector);
        require(token.totalSupply() == LOCKFUL, "once");
        // only the pool shows a payment to its locks
        vm.prank(ALICE);
        vm.expectRevert(TaxisLocks.NotReserver.selector);
        locks.show(ONE, "", HDR, 1, raw, proofOne(raw), 1, 0);
    }

    /// a lock mints once
    function test_a_second_payment_to_a_minted_lock_mints_nothing() public {
        fill(ALICE, ONE);
        refused(ONE, pays(ONE, SIZE, "again", ALICE), TaxisPool.AlreadyMinted.selector);
        refused(ONE, pays(ONE, SIZE, "another's", BOB), TaxisPool.AlreadyMinted.selector);
        require(pool.mintedOn(ONE) == LOCKFUL && token.totalSupply() == LOCKFUL, "one lockful");
    }

    /// a refused payment leaves the cap's count where it was, and showing does not count against it
    function test_refused_payments_leave_the_cap_alone() public {
        fill(ALICE, ONE);
        reserveFor(TWO, BOB, 0);
        require(pool.depositCount() == 1, "one");
        for (uint256 i = 0; i < 4; i++) {
            bytes32 coin = keccak256(abi.encode("spam", i));
            refused(TWO, pays(TWO, SIZE + 1, string(abi.encodePacked(coin)), BOB), TaxisPool.WrongAmount.selector);
        }
        require(pool.depositCount() == 1 && pool.mintedOn(TWO) == 0, "still one");
        fill(BOB, TWO);
        require(pool.depositCount() == 2 && token.totalSupply() == 2 * LOCKFUL, "a day still has its places");
    }

    function test_a_payment_to_one_lock_does_not_mint_for_another() public {
        reserveFor(TWO, ALICE, 0);
        refused(TWO, pays(ONE, SIZE, "coin", ALICE), TaxisLocks.NotPaid.selector);
    }

    function test_nobody_claims_a_listed_lock_around_the_pool() public {
        bytes memory raw = pays(ONE, SIZE, "coin", ALICE);
        show(raw);
        vm.prank(ALICE);
        vm.expectRevert(TaxisLocks.NotReserver.selector);
        locks.claim(ONE, "", "", 1, raw, proofOne(raw), 1, 0);
    }

    function test_too_little_uses_nothing_up() public {
        reserveFor(ONE, ALICE, 0);
        bytes memory small = pays(ONE, SIZE - 1, "short", ALICE);
        refused(ONE, small, TaxisPool.WrongAmount.selector);
        bytes32 id = keccak256(abi.encode(txidOf(small), uint256(0)));
        require(!locks.shown(id) && pool.depositCount() == 0 && pool.mintedOn(ONE) == 0, "undone");
        fill(ALICE, ONE);
        require(token.balanceOf(ALICE) == LOCKFUL, "then a full payment mints");
    }

    /// the pool mints one lockful per payment and nothing else: a payment of any other amount, up to the 64-bit field
    /// a raw transaction can hold, is refused, so no single payment mints more than `size` and `perDay` caps the day
    function test_a_payment_of_any_other_amount_mints_nothing() public {
        reserveFor(ONE, ALICE, 0);
        uint64[4] memory amounts = [SIZE + 1, SIZE * 3, type(uint64).max, uint64(type(uint64).max - SIZE)];
        for (uint256 i = 0; i < amounts.length; i++) {
            refused(ONE, pays(ONE, amounts[i], string(abi.encodePacked("big", i)), ALICE), TaxisPool.WrongAmount.selector);
        }
        require(token.totalSupply() == 0 && pool.mintedOn(ONE) == 0 && pool.depositCount() == 0, "nothing minted");
        fill(ALICE, ONE);
        require(token.totalSupply() == LOCKFUL && pool.mintedOn(ONE) == LOCKFUL, "exactly one lockful");
    }

    /// whatever the relay shows, a day mints at most perDay lockfuls
    function test_a_day_mints_at_most_perday_lockfuls() public {
        bytes32 seed = keccak256("three");
        bytes32 key = outputKey(seed);
        shareAll(seed, key);
        bytes32[2] memory keys = [ONE, TWO];
        for (uint256 i = 0; i < PER_DAY; i++) {
            reserveFor(keys[i], ALICE, 0);
            deposit(keys[i], pays(keys[i], SIZE, string(abi.encodePacked("d", i)), ALICE));
        }
        reserveFor(key, ALICE, 0);
        require(token.totalSupply() == PER_DAY * LOCKFUL, "perDay lockfuls and no more");
        bytes memory raw = pays(key, SIZE, "d-more", ALICE);
        show(raw);
        bytes32 more = send(key, raw);
        deepen(more);
        vm.expectRevert(TaxisPool.Capped.selector);
        pool.finalize(more);
    }

    function test_any_holder_redeems_any_paid_lock() public {
        fill(ALICE, ONE);
        fill(BOB, TWO);
        vm.prank(ALICE);
        token.transfer(address(this), LOCKFUL);
        matured();
        // a lock someone else paid
        pool.redeem(TWO, NEW_KEY);
        require(pool.redeemKeyOf(SEED_TWO) == NEW_KEY, "named");
        require(token.balanceOf(address(this)) == 0 && token.totalSupply() == LOCKFUL, "burned");
    }

    function test_redeeming_needs_the_tokens_and_a_paid_lock() public {
        fill(ALICE, ONE);
        matured();
        // no tokens
        vm.expectRevert();
        pool.redeem(ONE, NEW_KEY);
        // listed but never paid
        vm.prank(ALICE);
        vm.expectRevert(TaxisPool.NotPaid.selector);
        pool.redeem(TWO, NEW_KEY);
        // no key
        vm.prank(ALICE);
        vm.expectRevert(Secp256k1.NotOnCurve.selector);
        pool.redeem(ONE, 0);
        // a key no BIP-340 signature can be by: no point has x = 7, so the gate could never open the lock
        vm.prank(ALICE);
        vm.expectRevert(Secp256k1.NotOnCurve.selector);
        pool.redeem(ONE, bytes32(uint256(7)));
        // nor x at or above the field
        vm.prank(ALICE);
        vm.expectRevert(Secp256k1.NotOnCurve.selector);
        pool.redeem(ONE, bytes32(type(uint256).max));
        require(token.balanceOf(ALICE) == LOCKFUL, "kept");
        vm.prank(ALICE);
        pool.redeem(ONE, NEW_KEY);
        // and not twice, even with tokens
        fill(ALICE, TWO);
        vm.prank(ALICE);
        vm.expectRevert(TaxisPool.AlreadyRedeemed.selector);
        pool.redeem(ONE, NEW_KEY);
    }

    /// a lock backs the one lockful it minted, so burning that is all it takes to redeem it
    function test_a_lock_is_redeemed_by_burning_all_it_minted() public {
        fill(ALICE, ONE);
        matured();
        // not by someone who holds none of it
        vm.prank(BOB);
        vm.expectRevert();
        pool.redeem(ONE, NEW_KEY);
        vm.prank(ALICE);
        pool.redeem(ONE, NEW_KEY);
        require(token.totalSupply() == 0 && pool.redeemKeyOf(SEED_ONE) == NEW_KEY, "all burned, key named");
    }

    function test_a_lock_is_redeemable_as_soon_as_it_has_minted() public {
        reserveFor(ONE, BOB, 0);
        bytes memory raw = pays(ONE, SIZE, "coin", BOB);
        show(raw);
        bytes32 id = send(ONE, raw);
        vm.prank(BOB);
        vm.expectRevert(TaxisPool.NotPaid.selector);
        pool.redeem(ONE, NEW_KEY);
        mintIt(id);
        vm.prank(BOB);
        pool.redeem(ONE, NEW_KEY);
        require(pool.redeemKeyOf(SEED_ONE) == NEW_KEY && token.totalSupply() == 0, "named");
    }

    /// a payment shown after the lock was redeemed would mint tokens nothing backs: its coin is the redeemer's
    function test_a_redeemed_lock_takes_no_more_payments() public {
        fill(ALICE, ONE);
        matured();
        vm.prank(ALICE);
        pool.redeem(ONE, NEW_KEY);
        refused(ONE, pays(ONE, SIZE, "late", BOB), TaxisPool.AlreadyRedeemed.selector);
        require(token.totalSupply() == 0, "nothing minted");
    }

    function test_a_claim_sent_to_the_pool_is_not_backing() public {
        fill(ALICE, ONE);
        matured();
        // a claim the pool did not make, on a locks contract anyone reserves on, handed to the pool
        TaxisLocks open = new TaxisLocks(relay, 1, 0, address(0));
        bytes32 stray = keccak256("stray");
        open.reserve(stray);
        bytes memory raw = pays(stray, SIZE, "coin", ALICE);
        show(raw);
        open.claim(stray, "", "", 1, raw, proofOne(raw), 1, 0);
        open.transfer(stray, address(pool));
        vm.prank(ALICE);
        vm.expectRevert(TaxisPool.NotListed.selector);
        pool.redeem(stray, NEW_KEY);
        require(token.balanceOf(ALICE) == LOCKFUL && token.totalSupply() == LOCKFUL, "untouched");
    }

    function test_only_the_pool_reserves_on_its_locks() public {
        // nobody can take a key on the pool's locks contract ahead of the pool, so a listing is never front-run
        bytes32 seed = keccak256("three");
        bytes32 key = outputKey(seed);
        vm.prank(BOB);
        vm.expectRevert(TaxisLocks.NotReserver.selector);
        locks.reserve(key);
        vm.expectRevert(TaxisLocks.NotReserver.selector);
        locks.reserve(key);
        shareAll(seed, key);
        require(pool.outputKeyOf(seed) == key, "listed");
    }

    function test_a_pool_takes_only_locks_that_name_it() public {
        // the setUp pool's locks name that pool, an open locks contract names nobody
        vm.expectRevert(TaxisPool.BadLocks.selector);
        poolOn(locks, makerList());
        TaxisLocks open = new TaxisLocks(relay, 1, 0, address(0));
        vm.expectRevert(TaxisPool.BadLocks.selector);
        poolOn(open, makerList());
    }

    function test_a_pool_takes_only_taproot_locks() public {
        // locks that name this pool and read another kind of output (OP_0 PUSH32, a P2WSH program): a lock's name is a
        // taproot output key, so no payment could match
        address next = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        TaxisLocks other = TaxisLocks(address(new StandInLocks(next, 0x0020)));
        vm.expectRevert(TaxisPool.BadLocks.selector);
        poolOn(other, makerList());
        // the same stand-in reading a taproot key is taken: it was the kind of output that was refused
        next = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        TaxisLocks same = TaxisLocks(address(new StandInLocks(next, 0x5120)));
        require(address(poolOn(same, makerList()).locks()) == address(same), "taproot locks are taken");
    }

    function test_the_fork_guard_covers_deposit_and_finalize_but_not_expire() public {
        TaxisLocks l = locksForNext();
        GuardedTaxisPool g = new GuardedTaxisPool(factory, l, SIZE, makerList(), GATE, words(), PER_DAY, mintWait(), 1, terms());
        // the guard runs before any other check, so no listing or proof is needed to see it
        vm.expectRevert(ForkGuard.ForkUnavailable.selector);
        g.deposit(bytes32(0), "", "", 0, "", "", 0, 0);
        vm.expectRevert(ForkGuard.ForkUnavailable.selector);
        g.finalize(bytes32(0));
        // `expire` reaches its own check
        vm.expectRevert(TaxisPool.NotPending.selector);
        g.expire(bytes32(0));
    }

    // ---- the daily cap ----

    function test_the_daily_cap() public {
        bytes32 seed = keccak256("three");
        bytes32 key = outputKey(seed);
        shareAll(seed, key);
        fill(ALICE, ONE);
        fill(ALICE, TWO);
        reserveFor(key, BOB, 0);
        bytes memory raw = pays(key, SIZE, "coin", BOB);
        show(raw);
        bytes32 id = send(key, raw);
        deepen(id);
        vm.expectRevert(TaxisPool.Capped.selector);
        pool.finalize(id);
        // a day after the first of the two takes it
        require(pool.depositCount() == 2, "two so far");
        uint256 first = pool.depositTime(0);
        vm.warp(first + 1 days - 1);
        vm.expectRevert(TaxisPool.Capped.selector);
        pool.finalize(id);
        vm.warp(first + 1 days);
        mintIt(id);
        require(token.balanceOf(BOB) == LOCKFUL && pool.depositCount() == 3, "next day");
    }

    /// the window is the last 24 hours, not the calendar day
    function test_the_cap_holds_across_midnight() public {
        bytes32 seed = keccak256("three");
        bytes32 key = outputKey(seed);
        shareAll(seed, key);
        vm.warp(10 days - 12);
        fill(ALICE, ONE);
        fill(ALICE, TWO);
        vm.warp(10 days);
        reserveFor(key, BOB, 0);
        bytes memory raw = pays(key, SIZE, "coin", BOB);
        show(raw);
        bytes32 id = send(key, raw);
        deepen(id);
        vm.expectRevert(TaxisPool.Capped.selector);
        pool.finalize(id);
        vm.warp(11 days - 12);
        mintIt(id);
        require(token.balanceOf(BOB) == LOCKFUL, "a day after the first two");
    }

    function test_nothing_expires() public {
        vm.warp(block.timestamp + 20 * 365 days);
        bytes32 seed = keccak256("twenty years on");
        shareAll(seed, outputKey(seed));
        require(pool.outputKeyOf(seed) == outputKey(seed), "still lists");
        reserveFor(ONE, ALICE, 0);
        fill(ALICE, ONE);
        require(token.balanceOf(ALICE) == LOCKFUL, "still mints");
        vm.warp(block.timestamp + 20 * 365 days);
        vm.prank(ALICE);
        pool.redeem(ONE, NEW_KEY);
        require(token.balanceOf(ALICE) == 0, "still redeems");
    }

    function test_the_constructor_is_checked() public {
        TaxisLocks l = locksForNext();
        vm.expectRevert(TaxisPool.Zero.selector);
        new TaxisPool(factory, l, SIZE, makerList(), GATE, words(), 0, 0, 1, terms());
        // the gate's key is an element of the field, every word is positive, and a lock has two makers at least
        l = locksForNext();
        vm.expectRevert(TaxisPool.BadGate.selector);
        new TaxisPool(factory, l, SIZE, makerList(), 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001, words(), PER_DAY, 0, 1, terms());
        for (uint256 i; i < 9; ++i) {
            uint64[9] memory w = words();
            w[i] = 0;
            l = locksForNext();
            vm.expectRevert(TaxisPool.BadWords.selector);
            new TaxisPool(factory, l, SIZE, makerList(), GATE, w, PER_DAY, 0, 1, terms());
        }
        address[] memory one = new address[](1);
        one[0] = maker(0);
        l = locksForNext();
        vm.expectRevert(TaxisPool.BadMakers.selector);
        new TaxisPool(factory, l, SIZE, one, GATE, words(), PER_DAY, 0, 1, terms());
    }

    // ---- what a payment's transaction must be

    /// the first transaction of a block is its coinbase, which pays no one a lock's coin
    function test_a_coinbase_position_is_refused() public {
        reserveFor(ONE, ALICE, 0);
        bytes memory raw = pays(ONE, SIZE, "coin", ALICE);
        show(raw);
        vm.expectRevert(TaxisLocks.BadTx.selector);
        pool.deposit(ONE, "", HDR, 1, raw, proofOne(raw), 0, 0);
        require(token.totalSupply() == 0, "nothing minted");
    }

    /// no inputs is the marker of a transaction with witness data: its outputs would be read from the wrong place
    function test_a_transaction_with_no_inputs_is_refused() public {
        reserveFor(ONE, ALICE, 0);
        bytes memory raw = abi.encodePacked(
            hex"02000000", hex"00", hex"02", lockOutput(ONE, SIZE), mintOutput(ALICE), hex"00000000"
        );
        refused(ONE, raw, TaxisLocks.BadTx.selector);
        // the claim of a lock does the same
        TaxisLocks open = new TaxisLocks(relay, 1, 0, address(0));
        open.reserve(ONE);
        show(raw);
        vm.expectRevert(TaxisLocks.BadTx.selector);
        open.claim(ONE, "", "", 1, raw, proofOne(raw), 1, 0);
    }

    // ---- listing ----

    function test_listed_locks_are_the_pool_s() public view {
        require(pool.outputKeyOf(SEED_ONE) == ONE && pool.outputKeyOf(SEED_TWO) == TWO, "keyed");
        (,, address r1,,) = locks.locks(ONE);
        (,, address r2,,) = locks.locks(TWO);
        require(r1 == address(pool) && r2 == address(pool), "reserved by the pool");
    }

    function test_listing_needs_every_maker() public {
        bytes32 seed = keccak256("three");
        bytes32 key = outputKey(seed);
        shareAs(0, seed, key);
        shareAs(1, seed, key);
        vm.expectRevert(TaxisPool.Incomplete.selector);
        pool.list(seed, key);
        // the last share without a key does not list
        shareAs(2, seed, 0);
        require(pool.outputKeyOf(seed) == 0, "not yet");
        vm.prank(BOB);
        pool.list(seed, key);
        require(pool.outputKeyOf(seed) == key, "listed by anyone");
    }

    function test_only_makers_share_and_once() public {
        bytes32 seed = keccak256("three");
        (bytes memory point, bytes memory proof) = shareOf(seed, 0);
        vm.prank(BOB);
        vm.expectRevert(TaxisPool.NotMaker.selector);
        pool.share(seed, point, proof, "", 0);
        vm.prank(maker(0));
        pool.share(seed, point, proof, "", 0);
        vm.prank(maker(0));
        vm.expectRevert(TaxisPool.AlreadyShared.selector);
        pool.share(seed, point, proof, "", 0);
    }

    function test_a_share_for_any_other_statement_is_refused() public {
        bytes32 seed = keccak256("three");
        uint256 d = scalar(seed, 0);
        bytes memory point = pointOf(d);
        bytes memory head = pool.header(seed);
        // signed over another seed's header
        refuseShare(seed, point, sign(d, challenge(pool.header(SEED_ONE), maker(0), point)), TaxisPool.BadShare.selector);
        // over the same header with another gate program: the first public input sits after prefix and seed
        bytes memory other = bytes.concat(head);
        other[80 + 32] = bytes1(uint8(other[80 + 32]) ^ 1);
        refuseShare(seed, point, sign(d, challenge(other, maker(0), point)), TaxisPool.BadShare.selector);
        // over another pool's header: the digest names the pool
        TaxisPool elsewhere = deployPool(makerList());
        refuseShare(seed, point, sign(d, challenge(elsewhere.header(seed), maker(0), point)), TaxisPool.BadShare.selector);
        // and the right one is taken
        bytes memory proof = sign(d, challenge(head, maker(0), point));
        vm.prank(maker(0));
        pool.share(seed, point, proof, "", 0);
    }

    function test_a_point_whose_scalar_is_unknown_is_refused() public {
        bytes32 seed = keccak256("three");
        // someone else's point with a proof by another key: as a point picked to cancel the others would be
        bytes memory point = pointOf(scalar(seed, 1));
        bytes memory proof = sign(scalar(seed, 0), challenge(pool.header(seed), maker(0), point));
        refuseShare(seed, point, proof, TaxisPool.BadShare.selector);
        // a broken signature
        (bytes memory good, bytes memory sig) = shareOf(seed, 0);
        sig[63] = bytes1(uint8(sig[63]) ^ 1);
        refuseShare(seed, good, sig, TaxisPool.BadShare.selector);
        // not a compressed point, and not on the curve
        refuseShare(seed, abi.encodePacked(bytes1(0x04), bytes32(good)), sig, TaxisPool.BadShare.selector);
        refuseShare(seed, abi.encodePacked(bytes1(0x02), bytes32(uint256(5))), sig, Secp256k1.NotOnCurve.selector);
    }

    function test_a_share_is_its_maker_s_alone() public {
        bytes32 seed = keccak256("three");
        (bytes memory point, bytes memory proof) = shareOf(seed, 0);
        vm.prank(maker(0));
        pool.share(seed, point, proof, "", 0);
        // another maker sends the same point and proof: the proof names maker 0
        vm.prank(maker(1));
        vm.expectRevert(TaxisPool.BadShare.selector);
        pool.share(seed, point, proof, "", 0);
        // the proof is for this seed's header, this pool and this maker: the same bytes mean nothing elsewhere
        require(pool.shareCount(seed) == 1, "only the first");
    }

    function test_two_shares_never_have_one_x() public {
        bytes32 seed = keccak256("three");
        (bytes memory point, bytes memory proof) = shareOf(seed, 0);
        vm.prank(maker(0));
        pool.share(seed, point, proof, "", 0);
        // someone who holds the first share's scalar signs for the second maker: the proof is good, the x is not new
        bytes memory again = sign(scalar(seed, 0), challenge(pool.header(seed), maker(1), point));
        vm.prank(maker(1));
        vm.expectRevert(TaxisPool.DuplicateShare.selector);
        pool.share(seed, point, again, "", 0);
        // and the negated point has the same x
        bytes32 px;
        assembly {
            px := mload(add(point, 33))
        }
        bytes memory flipped = abi.encodePacked(point[0] == 0x02 ? bytes1(0x03) : bytes1(0x02), px);
        bytes memory flippedProof = sign(N - scalar(seed, 0), challenge(pool.header(seed), maker(2), flipped));
        vm.prank(maker(2));
        vm.expectRevert(TaxisPool.DuplicateShare.selector);
        pool.share(seed, flipped, flippedProof, "", 0);
        require(pool.shareCount(seed) == 1, "the second and third were refused");
    }

    function refuseShare(bytes32 seed, bytes memory point, bytes memory proof, bytes4 why) internal {
        vm.prank(maker(0));
        vm.expectRevert(why);
        pool.share(seed, point, proof, "", 0);
    }

    function test_only_the_key_the_shares_add_up_to() public {
        bytes32 seed = keccak256("three");
        shareAll(seed, 0);
        // the untweaked sum, the key of another seed, and the right key with one share's sign flipped
        vm.expectRevert(TaxisPool.NotTheKey.selector);
        pool.list(seed, internalKey(seed));
        vm.expectRevert(TaxisPool.NotTheKey.selector);
        pool.list(seed, ONE);
        pool.list(seed, outputKey(seed));
    }

    function test_the_last_share_with_a_wrong_key_fails_whole() public {
        bytes32 seed = keccak256("three");
        shareAs(0, seed, 0);
        shareAs(1, seed, 0);
        (bytes memory point, bytes memory proof) = shareOf(seed, 2);
        vm.prank(maker(2));
        vm.expectRevert(TaxisPool.NotTheKey.selector);
        pool.share(seed, point, proof, "", ONE);
        require(pool.shareCount(seed) == 2, "undone");
    }

    function test_a_seed_lists_once() public {
        vm.expectRevert(TaxisPool.SeedListed.selector);
        pool.list(SEED_ONE, ONE);
        (bytes memory point, bytes memory proof) = shareOf(SEED_ONE, 0);
        vm.prank(maker(0));
        vm.expectRevert(TaxisPool.SeedListed.selector);
        pool.share(SEED_ONE, point, proof, "", 0);
    }

    function test_the_maker_set_is_checked() public {
        TaxisLocks l = locksForNext();
        vm.expectRevert(TaxisPool.BadMakers.selector);
        poolOn(l, new address[](0));
        address[] memory twice = makerList();
        twice[2] = twice[0];
        l = locksForNext();
        vm.expectRevert(TaxisPool.BadMakers.selector);
        poolOn(l, twice);
        address[] memory zero = makerList();
        zero[1] = address(0);
        l = locksForNext();
        vm.expectRevert(TaxisPool.BadMakers.selector);
        poolOn(l, zero);
        l = locksForNext();
        vm.expectRevert(TaxisPool.Zero.selector);
        new TaxisPool(factory, l, SIZE, makerList(), 0, words(), PER_DAY, 0, 1, terms());
    }

    /// the gate program reads mapping slot 7 at keccak256(seed ‖ 7); moving it changes every gate built for it
    function test_the_gate_slot() public {
        fill(ALICE, ONE);
        matured();
        require(pool.seedOf(ONE) == SEED_ONE && pool.redeemKeyOf(SEED_ONE) == 0, "not yet");
        vm.prank(ALICE);
        pool.redeem(ONE, NEW_KEY);
        bytes32 slot = keccak256(abi.encode(SEED_ONE, uint256(7)));
        require(vm.load(address(pool), slot) == NEW_KEY, "slot 7 holds the key, by seed");
        require(pool.redeemKeyOf(SEED_TWO) == 0, "only the burned lock's");
    }

    function test_the_curve_constants() public pure {
        require(Secp256k1.P == 2 ** 256 - 2 ** 32 - 977, "p");
        require(Secp256k1.N == 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141, "n");
        uint256 x = Secp256k1.GX;
        uint256 y = Secp256k1.GY;
        require(mulmod(y, y, Secp256k1.P) == addmod(mulmod(mulmod(x, x, Secp256k1.P), x, Secp256k1.P), 7, Secp256k1.P), "G on the curve");
    }

    /// the header as `file::write_header` lays it out: magic, nine u64, seed, five Fr, all little-endian
    function test_the_header_bytes() public view {
        bytes memory h = pool.header(SEED_ONE);
        require(h.length == 8 + 72 + 32 + 160, "272 bytes");
        bytes memory expectPrefix = hex"54584c4f434b3031" hex"6400000000000000" hex"8000000000000000"
            hex"0800000000000000" hex"0800000000000000" hex"0300000000000000" hex"0100000000000000"
            hex"0100000000000000" hex"4000000000000000" hex"4000000000000000";
        for (uint256 i; i < 80; ++i) {
            require(h[i] == expectPrefix[i], "prefix");
        }
        bytes32 seed;
        bytes32 vkey;
        bytes32 digest;
        bytes32 exitCode;
        bytes32 root;
        bytes32 nonce;
        assembly {
            seed := mload(add(h, 112))
            vkey := mload(add(h, 144))
            digest := mload(add(h, 176))
            exitCode := mload(add(h, 208))
            root := mload(add(h, 240))
            nonce := mload(add(h, 272))
        }
        require(seed == SEED_ONE, "seed as is");
        require(vkey == hex"e5d4c3f2e1a3b1d0c2d0c7e3f2a3d6161e4b1cbab3a1d0a20ece46cd8b5daa00", "vkey little-endian");
        require(root == hex"5253f257d0403257286d46defa5bc098b01408cd500ec06c4d9798e90e852f00", "vk root little-endian");
        require(exitCode == 0, "exit 0");
        // the v2 nonce (taxis/STATEMENT-v2.md), computed apart (Python) for SEED_ONE under these words: three of its
        // words (c556e20a, 8ce12fdd, be37791f) are above KoalaBear's p and are reduced, as SP1 reduces them
        require(pool.proofNonce(SEED_ONE) == 0x0000000000000000000000000000000008cadc4123784bf72d45bad5bf37791e, "nonce");
        require(nonce == hex"1e7937bfd5ba452df74b782341dcca0800000000000000000000000000000000", "nonce little-endian");
        // the digest's top 3 bits are cleared: in little-endian, the high bits of the last byte
        require(uint8(digest[31]) < 0x20, "253 bits");
        require(
            pool.gateDigest(SEED_ONE)
                == sha256(
                    abi.encodePacked(
                        "tacit-taxis-statement-v2",
                        hex"01000000",
                        hex"3c000000",
                        bytes8(0x697a000000000000),
                        address(pool),
                        SEED_ONE
                    )
                )
                    & bytes32((uint256(1) << 253) - 1),
            "digest of S: kind 1, 60 bytes, chain 31337, pool, seed"
        );
    }

    function test_the_token_is_canonical_and_the_pool_s_alone() public {
        require(token.MINTER() == address(pool) && token.decimals() == 18, "the pool's, 18 decimals");
        require(keccak256(bytes(token.symbol())) == keccak256("txBTC2"), "symbol");
        require(SIZE * pool.UNIT_SCALE() == LOCKFUL, "1e10 to a sat");
        fill(ALICE, ONE);
        vm.expectRevert();
        token.mint(BOB, 1);
        vm.expectRevert();
        token.burn(ALICE, 1);
        // less than a lock's worth redeems nothing
        vm.prank(ALICE);
        token.transfer(BOB, 1);
        matured();
        vm.prank(ALICE);
        vm.expectRevert();
        pool.redeem(ONE, NEW_KEY);
    }

    function test_a_token_etched_first_is_taken_up() public {
        // deployPool makes the pool's locks contract first, then the pool. Someone else etches, so that this
        // contract's own nonce stays where the address was computed from
        address next = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        vm.prank(BOB);
        (, address early) = factory.etchCanonical(next, bytes32(0), next, "txBTC2", 18, bytes32(0));
        TaxisPool second = deployPool(makerList());
        require(address(second) == next && address(second.token()) == early, "taken up");
    }

    // ---- a share made by the Rust maker (`tests/pool_header.rs`), from this header ----

    bytes32 constant SEED_RUST = keccak256("seed rust");

    /// prints the bytes `tests/pool_header.rs` pins: `forge test --mt test_rust_header -vvvv`
    function test_rust_header() public view returns (bytes memory) {
        return pool.header(SEED_RUST);
    }

    /// the share `tests/pool_header.rs` makes with the Rust maker's own signing (`lock::sign_share`) over the header
    /// that crate read from this pool
    function test_a_share_made_in_rust() public {
        bytes memory point = hex"026db3acb18b64f526fea70dd09fa1615f19e56a6591d0eef627543863aa99276d";
        bytes memory proof = hex"f67bfde90e31e25bd342df08bf2ec56ea472db8ed181f452fe25aa58e2652e8c957a5f26d24b8f7269103b2ecdb8048e5e5b0bae3493388620f6f1c0baba628d";
        vm.prank(maker(0));
        pool.share(SEED_RUST, point, proof, "ipfs://ciphertext", 0);
        require(pool.shareCount(SEED_RUST) == 1, "taken");
        // the same share over another seed's header is refused
        vm.prank(maker(0));
        vm.expectRevert(TaxisPool.BadShare.selector);
        pool.share(keccak256("another"), point, proof, "ipfs://ciphertext", 0);
    }
}
