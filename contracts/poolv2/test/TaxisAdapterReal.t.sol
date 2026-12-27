// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";
import {HasherStack} from "./HasherStack.sol";
import {TaxisAdapter, ITaxisPool} from "../src/TaxisAdapter.sol";
import {FlagVerifier} from "./PoolV2Mocks.sol";
import {DeployTaxisAdapter} from "../script/DeployTaxisAdapter.s.sol";

/// What the test drives of the real TaxisPool and TaxisLocks beyond the adapter's own interface.
interface IRealTaxis is ITaxisPool {
    function header(bytes32 seed) external view returns (bytes memory);
    function share(bytes32 seed, bytes calldata point, bytes calldata proof, string calldata uri, bytes32 outputKey)
        external;
    function expire(bytes32 paymentId) external;
    function reserve(bytes32 outputKey, address to, bytes32 ref, address payIn, uint256 maxFee) external;
    function fee() external view returns (uint256);
    function redeemKeyOf(bytes32 seed) external view returns (bytes32);
}

/// TaxisPool's constructor argument of the same name.
struct FeeTerms {
    address token;
    uint96 minFee;
    uint32 doubling;
    uint32 step;
}

/// Stands in for the header relay: it vouches for the merkle root and the block history the test sets.
contract StubRelay {
    bytes32 public root;
    uint256 public tipHeight;
    mapping(bytes32 => uint256) internal sinceOf;
    mapping(bytes32 => bool) internal sinceSet;

    function set(bytes32 root_) external {
        root = root_;
    }

    function setTip(uint256 h) external {
        tipHeight = h;
    }

    function setSince(bytes32 blockHash, uint256 since) external {
        sinceSet[blockHash] = true;
        sinceOf[blockHash] = since;
    }

    function canonicalSince(bytes32 blockHash) external view returns (uint256) {
        return sinceSet[blockHash] ? sinceOf[blockHash] : 1;
    }

    function tip() external pure returns (bytes32) {
        return bytes32(uint256(1));
    }

    function blockTimestamp(bytes32) external view returns (uint32) {
        return uint32(block.timestamp);
    }

    function advanceTip(bytes calldata) external {}

    function verifyBlock(bytes calldata, uint256, uint256) external view returns (bytes32) {
        return root;
    }
}

contract StubCanonicalToken {
    address public immutable MINTER;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public totalSupply;

    constructor(address minter) {
        MINTER = minter;
    }

    function decimals() external pure returns (uint8) {
        return 18;
    }

    function mint(address to, uint256 a) external {
        require(msg.sender == MINTER);
        totalSupply += a;
        balanceOf[to] += a;
    }

    function burn(address from, uint256 a) external {
        require(msg.sender == MINTER);
        balanceOf[from] -= a;
        totalSupply -= a;
    }

    function approve(address s, uint256 a) external returns (bool) {
        allowance[msg.sender][s] = a;
        return true;
    }

    function transfer(address to, uint256 a) external returns (bool) {
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
        return true;
    }

    function transferFrom(address f, address to, uint256 a) external returns (bool) {
        if (allowance[f][msg.sender] != type(uint256).max) allowance[f][msg.sender] -= a;
        balanceOf[f] -= a;
        balanceOf[to] += a;
        return true;
    }
}

contract StubFactory {
    mapping(bytes32 => address) internal made;

    function deriveAssetId(address etcher, bytes32 salt, string calldata symbol, uint8 decimals, bytes32 cid)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(etcher, salt, symbol, decimals, cid));
    }

    function tokenOf(bytes32 id, address, string calldata, uint8, bytes32) external view returns (address) {
        return made[id];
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
        made[id] = token = address(new StubCanonicalToken(minter));
    }
}

/// TaxisAdapter against the compiled TaxisPool and TaxisLocks of taxis/sol (not a stand-in): makers list a lock, payments
/// to it are shown, minted after the wait and depth, settled, and the lock is redeemed. Only the header relay is stubbed, and
/// the canonical factory off a mainnet fork (on one, the deployed factory and its token are used). TaxisPool is built with its
/// own settings, so build it first; the suite skips without it:
///   (cd taxis/sol && forge build) && (cd contracts/poolv2 && forge test --match-contract TaxisAdapterReal -vv)
contract TaxisAdapterRealTest is Test {
    string constant OUT = "../../taxis/sol/out";
    address constant FACTORY = 0x0000000042c2D57499Df64BAF81bfA2C6E100535;
    uint256 constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    /// the id the live pool's open `register` gives the token
    uint256 TXBTC;
    StubCanonicalToken tac;
    bytes16 domain;
    uint256 constant UNIT = 1e10;
    uint64 constant SIZE = 10_000;
    uint256 constant AMOUNT = uint256(SIZE) * UNIT;
    uint256 constant DELAY = 300;
    uint256 constant WAIT = 6 hours;
    uint256 constant DEPTH = 36;
    /// TaxisLocks' least on Ethereum
    uint256 constant CONFIRMATIONS = 6;
    uint256 constant HEIGHT = 1000;
    uint256 constant INNER = 0x1234;
    bytes32 constant SEED = keccak256("adapter test seed");
    bytes32 constant REDEEM_KEY = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798;
    bytes constant COINBASE =
        hex"01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0451010151ffffffff0100f2052a01000000015100000000";

    StubRelay relay;
    IRealTaxis taxis;
    address token;
    ShieldedPoolV2 pool;
    TaxisAdapter adapter;
    bytes32 lockKey;
    address alice = makeAddr("alice");
    address keeper = makeAddr("keeper");

    function setUp() public {
        string memory poolJson = string.concat(OUT, "/TaxisPool.sol/TaxisPool.json");
        if (!vm.exists(poolJson) || !vm.contains(vm.readFile(poolJson), "pendingOf")) {
            vm.skip(true);
            return;
        }
        if (block.chainid == 1 && FACTORY.code.length == 0) revert("no canonical factory on this fork");
        vm.roll(block.number + 10_000);
        if (block.timestamp < 1_800_000_000) vm.warp(1_800_000_000);
        relay = new StubRelay();
        relay.setTip(HEIGHT + DEPTH);
        address factory = FACTORY.code.length != 0 ? FACTORY : address(new StubFactory());

        tac = new StubCanonicalToken(address(this));
        tac.mint(address(this), 1000 ether);
        address next = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        address locks = _deploy("TaxisLocks", abi.encode(address(relay), CONFIRMATIONS, DELAY, next));
        address[] memory makers = new address[](2);
        makers[0] = address(0xa0);
        makers[1] = address(0xa1);
        uint64[9] memory words = [uint64(100), 128, 8, 8, 3, 1, 1, 64, 64];
        taxis = IRealTaxis(
            _deploy(
                "TaxisPool",
                abi.encode(
                    factory, locks, SIZE, makers, uint256(0xaa5d8bcd), words,
                    uint256(10), WAIT, DEPTH,
                    FeeTerms(address(tac), 1 ether, 1 days, 1 hours)
                )
            )
        );
        assertEq(address(taxis), next);
        (bool okDomain, bytes memory d) = locks.staticcall(abi.encodeWithSignature("mintDomain()"));
        require(okDomain);
        domain = abi.decode(d, (bytes16));
        token = taxis.token();

        lockKey = _outputKey();
        for (uint256 i; i < 2; ++i) {
            uint256 d = _scalar(i);
            bytes memory point = _pointOf(d);
            bytes memory proof =
                _sign(d, sha256(abi.encodePacked("tacit-taxis/share/v2", taxis.header(SEED), makers[i], point)));
            vm.prank(makers[i]);
            taxis.share(SEED, point, proof, "ipfs://ciphertext", i == 1 ? lockKey : bytes32(0));
        }

        // the pool is live before txBTC exists: ETH only at deploy, txBTC listed later by anyone
        ShieldedPoolV2.AssetConfig[] memory cfg = new ShieldedPoolV2.AssetConfig[](1);
        cfg[0] = ShieldedPoolV2.AssetConfig(ETH, address(0), UNIT);
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(new FlagVerifier())), IPoolV2Hasher(address(HasherStack.make())), cfg);
        // exactly what the deploy script does
        adapter = new DeployTaxisAdapter().attach(pool, ITaxisPool(address(taxis)));
        TXBTC = adapter.asset();
        assertEq(TXBTC, pool.assetOfToken(token));
        assertEq(pool.unitOf(TXBTC), UNIT);
    }

    function _deploy(string memory name, bytes memory args) internal returns (address at) {
        bytes memory code = abi.encodePacked(vm.getCode(string.concat(OUT, "/", name, ".sol/", name, ".json")), args);
        assembly {
            at := create(0, add(code, 0x20), mload(code))
        }
        require(at != address(0), name);
    }

    // ─────────── makers' shares ───────────

    function _scalar(uint256 i) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode("share", SEED, i))) % N;
    }

    function _pointOf(uint256 d) internal returns (bytes memory) {
        VmSafe.Wallet memory w = vm.createWallet(d);
        return abi.encodePacked(w.publicKeyY & 1 == 1 ? bytes1(0x03) : bytes1(0x02), bytes32(w.publicKeyX));
    }

    function _tagged(string memory tag, bytes memory data) internal pure returns (bytes32) {
        bytes32 t = sha256(bytes(tag));
        return sha256(abi.encodePacked(t, t, data));
    }

    /// BIP-340 by the x-only key of d over m
    function _sign(uint256 d, bytes32 m) internal returns (bytes memory) {
        VmSafe.Wallet memory p = vm.createWallet(d);
        if (p.publicKeyY & 1 == 1) d = N - d;
        uint256 k = uint256(keccak256(abi.encode("nonce", d, m))) % N;
        VmSafe.Wallet memory r = vm.createWallet(k);
        if (r.publicKeyY & 1 == 1) k = N - k;
        uint256 e = uint256(_tagged("BIP0340/challenge", abi.encodePacked(r.publicKeyX, p.publicKeyX, m))) % N;
        return abi.encodePacked(r.publicKeyX, addmod(k, mulmod(e, d, N), N));
    }

    function _outputKey() internal returns (bytes32) {
        uint256 sum = addmod(_scalar(0), _scalar(1), N);
        VmSafe.Wallet memory p = vm.createWallet(sum);
        if (p.publicKeyY & 1 == 1) sum = N - sum;
        uint256 t = uint256(_tagged("TapTweak", abi.encodePacked(p.publicKeyX)));
        return bytes32(vm.createWallet(addmod(sum, t, N)).publicKeyX);
    }

    // ─────────── Bitcoin payments, each alone with a coinbase in its block ───────────

    function _memo() internal pure returns (bytes memory m) {
        m = new bytes(1152);
        m[0] = 0x01;
    }

    function _raw(string memory coin, bytes32 ref) internal view returns (bytes memory) {
        bytes8 value;
        for (uint256 i; i < 8; ++i) {
            value |= bytes8(bytes1(uint8(SIZE >> (8 * i)))) >> (8 * i);
        }
        return abi.encodePacked(
            hex"02000000", hex"01", keccak256(bytes(coin)), hex"00000000", hex"00", hex"ffffffff", hex"02",
            value, hex"225120", lockKey,
            bytes8(0), hex"4c6a4a", "TXMINT", domain, address(adapter), ref, hex"00000000"
        );
    }

    function _header(string memory blockTag, uint256 i) internal pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encode(blockTag, i)), bytes32(0), bytes16(0));
    }

    function _headers(string memory blockTag) internal pure returns (bytes memory out) {
        for (uint256 i; i <= CONFIRMATIONS; ++i) {
            out = bytes.concat(out, _header(blockTag, i));
        }
    }

    function _blockHash(string memory blockTag) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(sha256(_header(blockTag, 0))));
    }

    function _depositCall(string memory blockTag, bytes memory raw) internal returns (bytes memory) {
        bytes32 sibling = sha256(abi.encodePacked(sha256(COINBASE)));
        bytes32 txid = sha256(abi.encodePacked(sha256(raw)));
        relay.set(sha256(abi.encodePacked(sha256(abi.encodePacked(sibling, txid)))));
        bytes32[] memory p = new bytes32[](1);
        bytes32[] memory c = new bytes32[](1);
        p[0] = sibling;
        c[0] = txid;
        return abi.encodeCall(
            ITaxisPool.deposit,
            (lockKey, "", _headers(blockTag), HEIGHT, raw, abi.encode(p, COINBASE, c), 1, 0)
        );
    }

    function _reserve(address to, bytes32 ref) internal {
        tac.approve(address(taxis), type(uint256).max);
        taxis.reserve(lockKey, to, ref, address(tac), type(uint256).max);
    }

    function _pending(bytes32 id) internal view returns (address to) {
        (to,,,,,,) = taxis.pendingOf(id);
    }

    function _show(string memory blockTag, bytes memory raw) internal returns (bytes32) {
        bytes memory call_ = _depositCall(blockTag, raw);
        vm.prank(keeper);
        return adapter.show(call_);
    }

    function _redeemTx(uint256 nf, uint64 exit) internal view returns (ShieldedPoolV2.Transaction memory t) {
        t.root = pool.root();
        t.asset = TXBTC;
        t.nf = [nf, uint256(0)];
        t.recipient = address(adapter);
        t.caller = address(adapter);
        t.exit = exit;
        t.exitData = abi.encode(uint8(2), lockKey, REDEEM_KEY);
    }

    function _bal(address who) internal view returns (uint256 b) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSignature("balanceOf(address)", who));
        require(ok);
        return abi.decode(ret, (uint256));
    }

    // ─────────── the flow ───────────

    function _reservedAndShown() internal returns (bytes memory memo, bytes32 id) {
        memo = _memo();
        bytes32 ref = adapter.intentRef(INNER, memo, alice);
        _reserve(address(adapter), ref);
        id = _show("main", _raw("a", ref));
    }

    function test_showMintsNothingUntilTheWaitAndDepthAreMet() public {
        (bytes memory memo, bytes32 id) = _reservedAndShown();
        assertEq(_pending(id), address(adapter));
        assertEq(_bal(address(adapter)), 0);

        vm.expectRevert(abi.encodeWithSignature("TooSoon()"));
        adapter.settle(id, INNER, alice, memo);
        vm.warp(block.timestamp + WAIT);
        relay.setTip(HEIGHT + DEPTH - 1);
        vm.expectRevert(abi.encodeWithSignature("Shallow()"));
        adapter.settle(id, INNER, alice, memo);
        relay.setTip(HEIGHT + DEPTH);

        vm.expectRevert(TaxisAdapter.BadIntent.selector);
        adapter.settle(id, INNER + 1, alice, memo);
        assertEq(taxis.mintedOn(lockKey), 0, "a refused settle leaves nothing minted");

        vm.prank(keeper);
        adapter.settle(id, INNER, alice, memo);
        assertTrue(adapter.done(id));
        assertEq(pool.held(TXBTC), SIZE);
        assertEq(_bal(address(pool)), AMOUNT);
        assertEq(_bal(address(adapter)), 0);
    }

    function test_aPaymentToAnUnreservedLockIsRefused() public {
        bytes memory call_ = _depositCall("main", _raw("a", adapter.intentRef(INNER, _memo(), alice)));
        vm.expectRevert(abi.encodeWithSignature("NotReserved()"));
        adapter.show(call_);
    }

    function test_aLockReservedForSomeoneElseIsRefused() public {
        bytes32 ref = adapter.intentRef(INNER, _memo(), alice);
        _reserve(makeAddr("front-runner"), ref);
        bytes memory call_ = _depositCall("main", _raw("a", ref));
        vm.expectRevert(abi.encodeWithSignature("NotTheReservation()"));
        adapter.show(call_);
    }

    function test_aLockReservedForAnotherIntentIsRefused() public {
        _reserve(address(adapter), bytes32(uint256(1)));
        bytes memory call_ = _depositCall("main", _raw("a", adapter.intentRef(INNER, _memo(), alice)));
        vm.expectRevert(abi.encodeWithSignature("NotTheReservation()"));
        adapter.show(call_);
    }

    function test_aLockMintsOnceAndASecondShownPaymentCannot() public {
        (bytes memory memo, bytes32 a) = _reservedAndShown();
        bytes32 b = _show("main", _raw("b", adapter.intentRef(INNER, memo, alice)));
        vm.warp(block.timestamp + WAIT);
        vm.prank(makeAddr("anyone"));
        taxis.finalize(a);
        vm.expectRevert(abi.encodeWithSignature("AlreadyMinted()"));
        adapter.settle(b, INNER, alice, memo);
        adapter.settle(a, INNER, alice, memo);
        vm.expectRevert(TaxisAdapter.Done.selector);
        adapter.settle(a, INNER, alice, memo);
        assertEq(pool.held(TXBTC), SIZE);
    }

    function test_attachingWhenSomeoneElseAlreadyListedTheToken() public {
        TaxisAdapter again = new DeployTaxisAdapter().attach(pool, ITaxisPool(address(taxis)));
        assertEq(again.asset(), TXBTC);
    }

    function test_withdrawHasAShownPaymentMintedFirst() public {
        (bytes memory memo, bytes32 id) = _reservedAndShown();
        vm.warp(block.timestamp + WAIT);
        vm.prank(alice);
        adapter.withdraw(id, INNER, keccak256(memo), alice);
        assertEq(_bal(alice), AMOUNT);
        vm.expectRevert(TaxisAdapter.Done.selector);
        adapter.settle(id, INNER, alice, memo);
    }

    function test_onlyTheRefundAddressWithdraws() public {
        (bytes memory memo, bytes32 id) = _reservedAndShown();
        vm.warp(block.timestamp + WAIT);
        vm.expectRevert(TaxisAdapter.NotRefund.selector);
        adapter.withdraw(id, INNER, keccak256(memo), alice);
    }

    function test_aPaymentThatExpiresAndIsShownAgainSettlesWithTheSameIntent() public {
        bytes memory memo = _memo();
        bytes32 ref = adapter.intentRef(INNER, memo, alice);
        _reserve(address(adapter), ref);
        bytes memory raw = _raw("a", ref);
        bytes32 id = _show("first", raw);
        relay.setSince(_blockHash("first"), 0);
        vm.warp(block.timestamp + WAIT);
        vm.expectRevert(abi.encodeWithSignature("Interrupted()"));
        adapter.settle(id, INNER, alice, memo);

        vm.prank(makeAddr("anyone"));
        taxis.expire(id);
        vm.expectRevert(abi.encodeWithSignature("NotPending()"));
        adapter.settle(id, INNER, alice, memo);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSignature("NotPending()"));
        adapter.withdraw(id, INNER, keccak256(memo), alice);
        assertFalse(adapter.done(id));

        assertEq(_show("second", raw), id, "the same payment, the same id");
        vm.expectRevert(abi.encodeWithSignature("TooSoon()"));
        adapter.settle(id, INNER, alice, memo);
        vm.warp(block.timestamp + WAIT);
        adapter.settle(id, INNER, alice, memo);
        assertTrue(adapter.done(id));
        assertEq(pool.held(TXBTC), SIZE);
    }

    function test_aShieldedLockfulIsRedeemedOnce() public {
        (bytes memory memo, bytes32 id) = _reservedAndShown();
        ShieldedPoolV2.Transaction memory t = _redeemTx(77, SIZE);
        vm.expectRevert(TaxisAdapter.WrongExit.selector);
        adapter.redeem(t);

        vm.warp(block.timestamp + WAIT);
        adapter.settle(id, INNER, alice, memo);
        t = _redeemTx(77, 2 * SIZE);
        vm.expectRevert(TaxisAdapter.WrongExit.selector);
        adapter.redeem(t);
        assertFalse(pool.spent(77));

        t = _redeemTx(77, SIZE);
        adapter.redeem(t);
        assertTrue(pool.spent(77));
        assertEq(taxis.redeemKeyOf(SEED), REDEEM_KEY);
        assertEq(pool.held(TXBTC), 0);
        assertEq(_bal(address(pool)), 0);
        assertEq(_bal(address(adapter)), 0);

        t = _redeemTx(78, SIZE);
        vm.expectRevert();
        adapter.redeem(t);
        assertFalse(pool.spent(78));
    }
}
