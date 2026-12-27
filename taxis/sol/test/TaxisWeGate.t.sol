// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {TaxisLocks, IBitcoinHeaderRelay} from "../src/TaxisLocks.sol";
import {TaxisWeGate} from "../src/TaxisWeGate.sol";
import {FeeTerms} from "../src/FeeTerms.sol";
import {Secp256k1} from "../src/Secp256k1.sol";
import {TaxisGate} from "taxis-vault/TaxisGate.sol";
import {TaxisLock} from "taxis-vault/TaxisLock.sol";
import {TaxisVault} from "taxis-vault/TaxisVault.sol";
import {TaxisToken} from "taxis-vault/TaxisToken.sol";

interface Vm {
    function prank(address) external;
    function expectRevert(bytes4) external;
    function expectRevert(bytes calldata) external;
    function expectRevert() external;
    function getNonce(address) external view returns (uint64);
    function computeCreateAddress(address, uint256) external pure returns (address);
    function createWallet(uint256) external returns (Wallet memory);
    function load(address, bytes32) external view returns (bytes32);
    function warp(uint256) external;
    function roll(uint256) external;
    function etch(address, bytes calldata) external;
    function mockCall(address, bytes calldata, bytes calldata) external;
    function clearMockedCalls() external;
    function store(address, bytes32, bytes32) external;
    function expectEmit(bool, bool, bool, bool, address) external;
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

/// a contract that takes ERC-721s
contract NftSink {
    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return 0x150b7a02;
    }
}

/// a contract that refuses ERC-721s until it is told to take them
contract NftPickyReceiver {
    bool public accepting;
    uint256 public received;

    function accept() external {
        accepting = true;
    }

    function onERC721Received(address, address, uint256 id, bytes calldata) external returns (bytes4) {
        require(accepting, "refused");
        received = id;
        return 0x150b7a02;
    }
}

interface IGateRedeem {
    function redeem(uint256 id, bytes32 k, uint64 expiry, bytes32 rx, bytes32 s) external;
    function redeemCommit(uint256 id, uint64 expiry, bytes32 key) external;
}

/// a contract that redeems the NFT it is handed, from inside the hand-over
contract NftRedeemer {
    IGateRedeem gate;
    bytes32 k;
    uint64 expiry;
    bytes32 rx;
    bytes32 s;
    bool commit;
    bool public redeemed;

    function arm(IGateRedeem g, bytes32 k_, uint64 expiry_, bytes32 rx_, bytes32 s_, bool commit_) external {
        gate = g;
        k = k_;
        expiry = expiry_;
        rx = rx_;
        s = s_;
        commit = commit_;
    }

    function onERC721Received(address, address, uint256 id, bytes calldata) external returns (bytes4) {
        if (commit) gate.redeemCommit(id, expiry, k);
        else gate.redeem(id, k, expiry, rx, s);
        redeemed = true;
        return 0x150b7a02;
    }
}

/// stands in for the header chain: it vouches for whatever block the test last set, at the tip the test last set
/// a stand-in for a locks contract: it names its reserver, says which kind of output it reads, and has the three values a
/// gate puts in its class
contract StandInLocks {
    address public immutable RESERVER;
    bytes2 public immutable PROGRAM;
    address public constant relay = address(1);
    uint256 public constant CONFIRMATIONS = 1;
    uint256 public constant DELAY = 0;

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


/// Payments here are built by hand, each alone in its block; TaxisLocks.t.sol checks the parsing and the merkle path
/// against a real signet transaction.
abstract contract TaxisWeGateTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    uint64 constant SIZE = 10_000;
    /// the Bitcoin network the gate's class names: signet's genesis block
    bytes32 constant GENESIS = 0x00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6;
    address constant ALICE = address(0xa11ce);
    address constant BOB = address(0xb0b);
    uint256 constant N = Secp256k1.N;
    uint256 constant GATE = 0x00aa5d8bcd46ce0ea2d0a1b3ba1c4b1e16d6a3f2e3c7d0c2d0b1a3e1f2c3d4e5;
    uint256 constant MAKERS = 3;
    /// a date far ahead, which tests warp to (the gate has no dates); kind 2's horizon; and the daily cap, as deployed here
    uint256 constant LATE = 1_861_920_000; // 2029-01-01
    uint256 constant HORIZON = 1_893_456_000; // 2030-01-01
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
    /// the key the NFTs are redeemed for here: this is its private scalar, and `redeemKey()` its x-only public key
    uint256 constant RD = uint256(keccak256("the redeemer's key")) % Secp256k1.N;

    /// the header of the payments' block, as far as the stand-in relay is concerned
    bytes HDR = new bytes(80);

    AnyBlock relay;
    TaxisLocks locks;
    TaxisWeGate gate;
    TaxisLock nft;
    TaxisVault vault;
    NftSink sink;

    function setUp() public {
        relay = new AnyBlock();
        // a contract that takes NFTs, made here so that the gate below is at the address the flat pool's tests have (and
        // the Rust makers' fixtures made for them): the same creation order
        sink = new NftSink();
        // at an address of its own, so the gate's address (which a share made elsewhere names) does not move
        tac = StandInTac(address(0x7AC));
        vm.etch(address(tac), type(StandInTac).runtimeCode);
        tac.give(address(this), 1e40);
        gate = deployGate(makerList());
        tac.approve(address(gate), type(uint256).max);
        locks = gate.locks();
        nft = gate.lock();
        vault = gate.vault();
        ONE = outputKey(SEED_ONE);
        TWO = outputKey(SEED_TWO);
        // the last maker's share lists the first lock; the second is listed apart, by anyone
        shareAll(SEED_ONE, ONE);
        shareAll(SEED_TWO, 0);
        gate.list(SEED_TWO, TWO);
    }

    /// this test contract may be a recipient
    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return 0x150b7a02;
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

    /// seconds between showing and minting, in this suite's gate
    function mintWait() internal pure virtual returns (uint256) {
        return 0;
    }

    /// which kind of lock this suite's gate lists (kind 1: no version, no horizon)
    function version() internal pure virtual returns (TaxisWeGate.Version memory) {
        return TaxisWeGate.Version({kind: 1, lockVersion: 0, horizon: 0});
    }

    /// the gate's sizes: one, unless a suite names more
    function sizeList() internal pure virtual returns (uint64[] memory s) {
        s = new uint64[](1);
        s[0] = SIZE;
    }

    function oneSize(uint64 sats) internal pure returns (uint64[] memory s) {
        s = new uint64[](1);
        s[0] = sats;
    }

    function gateOn(TaxisLocks l, address[] memory m) internal returns (TaxisWeGate) {
        return new TaxisWeGate(GENESIS, l, sizeList(), m, GATE, words(), PER_DAY, mintWait(), 1, terms(), version());
    }

    function deployGate(address[] memory m) internal returns (TaxisWeGate) {
        return gateOn(locksForNext(), m);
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

    /// the share maker i puts into `seed`: its point, and its proof over this gate's header
    function shareOf(bytes32 seed, uint256 i) internal returns (bytes memory point, bytes memory proof) {
        uint256 d = scalar(seed, i);
        point = pointOf(d);
        proof = sign(d, challenge(gate.header(seed), maker(i), point));
    }

    function shareAs(uint256 i, bytes32 seed, bytes32 key) internal {
        (bytes memory point, bytes memory proof) = shareOf(seed, i);
        vm.prank(maker(i));
        gate.share(seed, point, proof, "ipfs://ciphertext", key);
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

    /// show `raw`, mined at `height`, to the gate
    function sendAt(bytes32 key, bytes memory raw, uint256 height) internal returns (bytes32) {
        return gate.deposit(key, "", HDR, height, raw, proofOne(raw), 1, 0);
    }

    /// finalize, with the relay's tip deep enough for the payment
    function mintIt(bytes32 id) internal {
        deepen(id);
        gate.finalize(id);
    }

    function deepen(bytes32 id) internal {
        (,, uint64 height,,,,,,,) = gate.pendingOf(id);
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
        (address to,,) = gate.reservationOf(key);
        if (to != address(0)) return;
        gate.reserve(key, who, ref, address(tac), type(uint256).max);
    }

    function fill(address who, bytes32 key) internal returns (uint256 id) {
        reserveFor(key, who, 0);
        deposit(key, pays(key, SIZE, string(abi.encodePacked("coin", who)), who));
        id = gate.nftOf(key);
    }

    /// past the wait after a lock's last deposit
    function matured() internal {
        vm.warp(block.timestamp + 3 days);
    }

    // ---- redeeming an NFT: the owner signs, with the key the lock is to be opened for, what TaxisGate asks ----

    /// the key the lock of SEED_ONE is redeemed for in this suite: kind 1's is the x-only public key of `RD`
    function redeemKey() internal virtual returns (bytes32) {
        return bytes32(vm.createWallet(RD).publicKeyX);
    }

    /// the arguments of kind 1's `redeem` for NFT `id`, signed by the key of scalar `d`, for whoever owns it now
    function signedArgs(uint256 id, uint256 d, uint64 expiry) internal returns (bytes32 k, bytes32 rx, bytes32 s) {
        k = bytes32(vm.createWallet(d).publicKeyX);
        bytes memory sig = sign(d, gate.ownerMessage(id, k, expiry));
        assembly {
            rx := mload(add(sig, 32))
            s := mload(add(sig, 64))
        }
    }

    /// the arguments this suite's redeem takes for NFT `id` (kind 2 takes no signature: its two are zero)
    function redeemArgs(uint256 id, uint256 d, uint64 expiry) internal virtual returns (bytes32 k, bytes32 rx, bytes32 s) {
        return signedArgs(id, d, expiry);
    }

    /// this suite's redeem of NFT `id`, called as the caller the test set up (a prank, an expected revert)
    function redeemRaw(uint256 id, bytes32 k, uint64 expiry, bytes32 rx, bytes32 s) internal virtual {
        gate.redeem(id, k, expiry, rx, s);
    }

    /// `who` redeems NFT `id` for `redeemKey()`, with a day to spare
    function redeemAs(address who, uint256 id) internal virtual {
        uint64 expiry = uint64(block.timestamp + 1 days);
        (bytes32 k, bytes32 rx, bytes32 s) = redeemArgs(id, RD, expiry);
        vm.prank(who);
        redeemRaw(id, k, expiry, rx, s);
    }

    /// what the owner of the moment hands a contract that redeems from inside the hand-over: the key, and the
    /// signature kind 1 needs for an NFT of epoch 1 owned by `owner`
    function holderArgs(address owner, uint64 expiry) internal virtual returns (bytes32 k, bytes32 rx, bytes32 s) {
        k = redeemKey();
        bytes memory sig = sign(RD, ownerMsg(gate.CLASS(), SEED_ONE, owner, k, 1, expiry));
        assembly {
            rx := mload(add(sig, 32))
            s := mload(add(sig, 64))
        }
    }

    /// whether this suite's redeem is kind 2's
    function commits() internal pure virtual returns (bool) {
        return false;
    }

    /// the statement S of this suite's kind for a gate and a seed, laid out here from its parts
    function statementOf(address pool, bytes32 seed) internal pure virtual returns (bytes memory) {
        return abi.encodePacked(
            "tacit-taxis-statement-v2", hex"01000000", hex"3c000000", bytes8(0x697a000000000000), pool, seed
        );
    }

    /// the message `TaxisGate.ownerMessage` has the key sign, built here from its parts: tagged fields, lengths first
    function ownerMsg(uint256 classId, bytes32 seed, address owner, bytes32 k, uint64 epoch, uint64 expiry)
        internal
        pure
        returns (bytes32)
    {
        return sha256(
            abi.encodePacked(
                hex"12000000",
                "Taxis/NFT/owner/v1",
                hex"20000000",
                classId,
                hex"20000000",
                seed,
                hex"14000000",
                owner,
                hex"20000000",
                k,
                hex"08000000",
                le8(epoch),
                hex"08000000",
                le8(expiry)
            )
        );
    }

    /// the owner message's layout, pinned apart from the code: for these inputs it is this digest, made with sha256 in
    /// Python (tagged fields, a u32 length first, the tag `Taxis/NFT/owner/v1`)
    function test_the_owner_message_known_answer() public pure {
        bytes32 got = ownerMsg(
            uint256(0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20),
            bytes32(hex"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            address(bytes20(hex"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")),
            bytes32(hex"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
            3,
            1900000000
        );
        require(got == 0x8fbb9eb257d6838413ab77e9b57a8e2eafa950a96b3cded66ad5319535394ed5, "known answer");
        require(got != 0xfc38fa4b372671e3bacc02b65955d5aaf40484cb7f565b0eabcfffe4d7946ba6, "not the old tag's");
    }

    /// the script `taxis/tests/pay.rs` builds, byte for byte: what a wallet puts in the payment
    function test_the_mint_script_bytes() public view {
        require(
            locks.mintDomain() == bytes16(sha256(abi.encodePacked("tacit-taxis/mint", bytes8(uint64(31337)), address(gate)))),
            "chain id big-endian, then the gate"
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

    function test_a_payment_issues_the_nft_to_the_account_it_names() public {
        reserveFor(ONE, ALICE, 0);
        bytes memory raw = pays(ONE, SIZE, "coin", ALICE);
        show(raw);
        // anyone may send the proof, and it still issues to the account the payment names
        vm.prank(BOB);
        bytes32 returned = gate.deposit(ONE, "", HDR, 1, raw, proofOne(raw), 1, 0);
        require(gate.depositCount() == 0 && gate.nftOf(ONE) == 0 && nft.balanceOf(ALICE) == 0, "shown, not yet issued");
        relay.setTip(2);
        vm.prank(BOB);
        gate.finalize(returned);
        uint256 id = nft.idOf(txidOf(raw), 0);
        require(nft.ownerOf(id) == ALICE && nft.balanceOf(BOB) == 0, "issued");
        require(gate.nftOf(ONE) == id && gate.depositCount() == 1, "recorded on the lock");
        // the id deposit returns is the one the record is kept under
        require(returned == keccak256(abi.encode(txidOf(raw), uint256(0))), "deposit returns the payment's id");
        (address to, uint64 sats, bytes32 ref) = gate.paymentOf(returned);
        require(to == ALICE && sats == SIZE && ref == 0, "the payment's record");
        require(locks.shown(returned), "shown");
        // the NFT's record: this payment's outpoint, this lock, this class
        TaxisLock.Record memory r = nft.record(id);
        require(r.txid == txidOf(raw) && r.vout == 0 && r.sats == SIZE && r.matureAt == uint64(block.timestamp), "outpoint, size");
        require(r.seed == SEED_ONE && r.outputKey == ONE && r.commitment == gate.ciphertextId(SEED_ONE), "the lock");
        require(r.classId == gate.CLASS(), "the class");
    }

    function test_a_front_runner_gets_nothing_from_a_payment_he_shows() public {
        reserveFor(ONE, ALICE, 0);
        bytes memory hers = pays(ONE, SIZE, "her coin", ALICE);
        show(hers);
        vm.prank(BOB);
        bytes32 id = gate.deposit(ONE, "", HDR, 1, hers, proofOne(hers), 1, 0);
        relay.setTip(2);
        vm.prank(BOB);
        gate.finalize(id);
        require(nft.balanceOf(BOB) == 0 && nft.balanceOf(ALICE) == 1, "hers");
        // a payment of his own issues for him, and costs him the coin
        fill(BOB, TWO);
        require(nft.balanceOf(BOB) == 1, "his own");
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
        require(gate.depositCount() == 0 && nft.balanceOf(ALICE) == 0, "nothing issued");
        // a payment that does name one still mints, the OP_RETURN before the lock output as well as after it
        bytes memory first = abi.encodePacked(
            hex"02000000", hex"01", inputOf("first"), hex"02", mintOutput(ALICE), lockOutput(ONE, SIZE), hex"00000000"
        );
        show(first);
        mintIt(gate.deposit(ONE, "", HDR, 1, first, proofOne(first), 1, 1));
        require(nft.balanceOf(ALICE) == 1, "output 1 pays the lock");
    }

    function test_a_payment_is_for_one_gate_on_one_chain() public {
        reserveFor(ONE, ALICE, 0);
        bytes memory raw = pays(ONE, SIZE, "one coin", ALICE);
        bytes16 here = locks.mintDomain();
        // two outputs with the tag, one of them this gate's
        bytes memory both = abi.encodePacked(
            hex"02000000", hex"01", inputOf("both"), hex"03", lockOutput(ONE, SIZE), mintOutput(ALICE),
            bytes8(0), hex"2c6a2a", "TXMINT", ~here, ALICE, hex"00000000"
        );
        refused(ONE, both, TaxisLocks.NoMint.selector);
        deposit(ONE, raw);
        // another gate listing the same key, same makers and same scalars
        gate = deployGate(makerList());
        tac.approve(address(gate), type(uint256).max);
        locks = gate.locks();
        nft = gate.lock();
        vault = gate.vault();
        shareAll(SEED_ONE, ONE);
        reserveFor(ONE, ALICE, 0);
        require(locks.mintDomain() != here, "each gate its own");
        refused(ONE, raw, TaxisLocks.NoMint.selector);
        // and the same gate under another chain id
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
        (address to,, bytes32 ref) = gate.paymentOf(id);
        require(to == BOB && ref == keccak256("intent") && nft.balanceOf(BOB) == 1, "kept");
    }

    function test_a_payment_is_shown_once() public {
        reserveFor(ONE, ALICE, 0);
        bytes memory raw = pays(ONE, SIZE, "coin", ALICE);
        show(raw);
        bytes32 id = send(ONE, raw);
        vm.expectRevert(TaxisLocks.AlreadyShown.selector);
        sendAt(ONE, raw, 1);
        mintIt(id);
        refused(ONE, raw, TaxisWeGate.AlreadyMinted.selector);
        require(gate.depositCount() == 1, "once");
        // only the gate shows a payment to its locks
        vm.prank(ALICE);
        vm.expectRevert(TaxisLocks.NotReserver.selector);
        locks.show(ONE, "", HDR, 1, raw, proofOne(raw), 1, 0);
    }

    /// a lock mints once
    function test_a_second_payment_to_a_minted_lock_mints_nothing() public {
        fill(ALICE, ONE);
        refused(ONE, pays(ONE, SIZE, "again", ALICE), TaxisWeGate.AlreadyMinted.selector);
        refused(ONE, pays(ONE, SIZE, "another's", BOB), TaxisWeGate.AlreadyMinted.selector);
        require(gate.nftOf(ONE) != 0 && gate.depositCount() == 1 && nft.balanceOf(BOB) == 0, "one NFT");
    }

    /// a refused payment leaves the cap's count where it was, and showing does not count against it
    function test_refused_payments_leave_the_cap_alone() public {
        fill(ALICE, ONE);
        reserveFor(TWO, BOB, 0);
        require(gate.depositCount() == 1, "one");
        for (uint256 i = 0; i < 4; i++) {
            bytes32 coin = keccak256(abi.encode("spam", i));
            refused(TWO, pays(TWO, SIZE + 1, string(abi.encodePacked(coin)), BOB), TaxisWeGate.WrongAmount.selector);
        }
        require(gate.depositCount() == 1 && gate.nftOf(TWO) == 0, "still one");
        fill(BOB, TWO);
        require(gate.depositCount() == 2 && nft.balanceOf(ALICE) == 1 && nft.balanceOf(BOB) == 1, "a day still has its places");
    }

    function test_a_payment_to_one_lock_does_not_mint_for_another() public {
        reserveFor(TWO, ALICE, 0);
        refused(TWO, pays(ONE, SIZE, "coin", ALICE), TaxisLocks.NotPaid.selector);
    }

    function test_nobody_claims_a_listed_lock_around_the_gate() public {
        bytes memory raw = pays(ONE, SIZE, "coin", ALICE);
        show(raw);
        vm.prank(ALICE);
        vm.expectRevert(TaxisLocks.NotReserver.selector);
        locks.claim(ONE, "", "", 1, raw, proofOne(raw), 1, 0);
    }

    function test_too_little_uses_nothing_up() public {
        reserveFor(ONE, ALICE, 0);
        bytes memory small = pays(ONE, SIZE - 1, "short", ALICE);
        refused(ONE, small, TaxisWeGate.WrongAmount.selector);
        bytes32 id = keccak256(abi.encode(txidOf(small), uint256(0)));
        require(!locks.shown(id) && gate.depositCount() == 0 && gate.nftOf(ONE) == 0, "undone");
        fill(ALICE, ONE);
        require(nft.balanceOf(ALICE) == 1, "then a full payment issues");
    }

    /// the gate mints one lockful per payment and nothing else: a payment of any other amount, up to the 64-bit field
    /// a raw transaction can hold, is refused, so no single payment mints more than `size` and `perDay` caps the day
    function test_a_payment_of_any_other_amount_mints_nothing() public {
        reserveFor(ONE, ALICE, 0);
        uint64[4] memory amounts = [SIZE + 1, SIZE * 3, type(uint64).max, uint64(type(uint64).max - SIZE)];
        for (uint256 i = 0; i < amounts.length; i++) {
            refused(ONE, pays(ONE, amounts[i], string(abi.encodePacked("big", i)), ALICE), TaxisWeGate.WrongAmount.selector);
        }
        require(gate.nftOf(ONE) == 0 && gate.depositCount() == 0, "nothing issued");
        fill(ALICE, ONE);
        require(gate.depositCount() == 1 && gate.nftOf(ONE) != 0, "exactly one NFT");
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
        require(gate.depositCount() == PER_DAY, "perDay NFTs and no more");
        bytes memory raw = pays(key, SIZE, "d-more", ALICE);
        show(raw);
        bytes32 more = send(key, raw);
        deepen(more);
        vm.expectRevert(TaxisWeGate.Capped.selector);
        gate.finalize(more);
    }

    function test_the_owner_redeems_the_nft_whoever_paid_for_it() public {
        uint256 one = fill(ALICE, ONE);
        uint256 two = fill(BOB, TWO);
        // the NFT of a lock someone else paid for, handed on
        vm.prank(ALICE);
        nft.transferFrom(ALICE, address(this), one);
        redeemAs(address(this), one);
        require(gate.redeemKeyOf(SEED_ONE) == redeemKey() && gate.redeemKeyOf(SEED_TWO) == 0, "named, for that lock alone");
        require(nft.balanceOf(address(this)) == 0 && nft.balanceOf(BOB) == 1, "burned, and the other kept");
        vm.expectRevert(abi.encodeWithSignature("ERC721NonexistentToken(uint256)", one));
        nft.ownerOf(one);
        require(nft.ownerOf(two) == BOB, "the other lock is still its owner's");
    }

    function test_redeeming_needs_the_owner_and_the_right_time() public {
        uint256 id = fill(ALICE, ONE);
        uint64 expiry = uint64(block.timestamp + 1 days);
        (bytes32 k, bytes32 rx, bytes32 s) = redeemArgs(id, RD, expiry);
        // not by someone who does not own it
        vm.prank(BOB);
        vm.expectRevert(TaxisGate.NotOwner.selector);
        redeemRaw(id, k, expiry, rx, s);
        // no key
        vm.prank(ALICE);
        vm.expectRevert(TaxisGate.InvalidOpening.selector);
        redeemRaw(id, 0, expiry, rx, s);
        require(nft.ownerOf(id) == ALICE && gate.redeemKeyOf(SEED_ONE) == 0, "kept");
        // after the expiry the same, right arguments are refused
        vm.warp(uint256(expiry) + 1);
        vm.prank(ALICE);
        vm.expectRevert(TaxisGate.InvalidOpening.selector);
        redeemRaw(id, k, expiry, rx, s);
        // and a fresh one is taken
        redeemAs(ALICE, id);
        require(nft.balanceOf(ALICE) == 0 && gate.redeemKeyOf(SEED_ONE) == k, "redeemed");
        // not twice: the NFT is gone
        vm.prank(ALICE);
        vm.expectRevert(abi.encodeWithSignature("ERC721NonexistentToken(uint256)", id));
        redeemRaw(id, k, uint64(block.timestamp + 1 days), rx, s);
    }

    function test_redeeming_burns_the_nft_and_names_the_key() public {
        uint256 id = fill(ALICE, ONE);
        redeemAs(ALICE, id);
        require(nft.balanceOf(ALICE) == 0 && gate.redeemKeyOf(SEED_ONE) == redeemKey(), "burned, key named");
        // the record of what the NFT was stays, for audit and so that its outpoint and seed are never issued again
        require(nft.record(id).seed == SEED_ONE && nft.usedSeed(SEED_ONE), "the record stays");
    }

    /// the release says which epoch of the NFT it opened: the moves it has had, a mint being the first
    function test_the_release_names_the_seed_the_holder_the_key_and_the_epoch() public {
        uint256 id = fill(ALICE, ONE);
        vm.prank(ALICE);
        nft.transferFrom(ALICE, BOB, id);
        uint64 epoch = nft.epoch(id);
        require(epoch > 1, "a mint and a move");
        uint64 expiry = uint64(block.timestamp + 1 days);
        (bytes32 k, bytes32 rx, bytes32 s) = redeemArgs(id, RD, expiry);
        vm.expectEmit(true, true, true, true, address(gate));
        emit TaxisGate.Released(SEED_ONE, id, BOB, k, epoch);
        vm.prank(BOB);
        redeemRaw(id, k, expiry, rx, s);
    }

    /// a seed that names a key already opens no NFT. Through the gate this cannot arise (a seed issues once), so the
    /// state is written straight: the opening is refused, and the NFT and the old key stay as they were
    function test_a_seed_that_names_a_key_already_is_not_opened_again() public {
        uint256 id = fill(ALICE, ONE);
        uint64 expiry = uint64(block.timestamp + 1 days);
        (bytes32 k, bytes32 rx, bytes32 s) = redeemArgs(id, RD, expiry);
        bytes32 old = bytes32(uint256(0xdead));
        vm.store(address(gate), keccak256(abi.encode(SEED_ONE, uint256(7))), old);
        require(gate.redeemKeyOf(SEED_ONE) == old, "written");
        vm.prank(ALICE);
        vm.expectRevert(TaxisGate.InvalidOpening.selector);
        redeemRaw(id, k, expiry, rx, s);
        require(nft.ownerOf(id) == ALICE && gate.redeemKeyOf(SEED_ONE) == old, "kept");
    }

    /// an NFT opens at its time and not before. This gate issues one as mature as the block that issued it, and a
    /// chain's clock does not run back, so the test sets the clock back to reach the check (the vendored `redeem`
    /// has the same one)
    function test_an_nft_opens_at_its_time_and_not_before() public {
        uint256 id = fill(ALICE, ONE);
        uint256 mature = nft.record(id).matureAt;
        uint64 expiry = uint64(mature + 1 days);
        (bytes32 k, bytes32 rx, bytes32 s) = redeemArgs(id, RD, expiry);
        vm.warp(mature - 1);
        vm.prank(ALICE);
        vm.expectRevert(TaxisGate.InvalidOpening.selector);
        redeemRaw(id, k, expiry, rx, s);
        require(nft.ownerOf(id) == ALICE && gate.redeemKeyOf(SEED_ONE) == 0, "kept");
        vm.warp(mature);
        vm.prank(ALICE);
        redeemRaw(id, k, expiry, rx, s);
        require(gate.redeemKeyOf(SEED_ONE) == k && nft.balanceOf(ALICE) == 0, "opened at its time");
    }

    /// the vault never redeems the NFT it holds: it has no call that does, and the check keeps it so for any later code
    /// of it. The test calls as the vault, which no real call can
    function test_the_vault_does_not_redeem_the_nft_it_holds() public {
        uint256 id = fill(ALICE, ONE);
        vm.prank(ALICE);
        nft.approve(address(vault), id);
        vm.prank(ALICE);
        vault.deposit(id);
        uint64 expiry = uint64(block.timestamp + 1 days);
        (bytes32 k, bytes32 rx, bytes32 s) = redeemArgs(id, RD, expiry);
        vm.prank(address(vault));
        vm.expectRevert(TaxisGate.NotOwner.selector);
        redeemRaw(id, k, expiry, rx, s);
        require(nft.ownerOf(id) == address(vault) && gate.redeemKeyOf(SEED_ONE) == 0, "kept in escrow");
    }

    function test_a_lock_is_redeemable_as_soon_as_it_has_issued() public {
        reserveFor(ONE, BOB, 0);
        bytes memory raw = pays(ONE, SIZE, "coin", BOB);
        show(raw);
        bytes32 pid = send(ONE, raw);
        uint256 id = nft.idOf(txidOf(raw), 0);
        // shown, not issued: there is no NFT to redeem
        require(gate.nftOf(ONE) == 0, "not issued");
        // (the call is made direct: `redeemAs` reads the NFT first, and that read is what would revert)
        bytes32 k = redeemKey();
        uint64 expiry = uint64(block.timestamp + 1 days);
        vm.prank(BOB);
        vm.expectRevert(abi.encodeWithSignature("ERC721NonexistentToken(uint256)", id));
        redeemRaw(id, k, expiry, bytes32(0), bytes32(0));
        mintIt(pid);
        redeemAs(BOB, id);
        require(gate.redeemKeyOf(SEED_ONE) == redeemKey() && nft.balanceOf(BOB) == 0, "named");
    }

    function test_a_redeemed_lock_takes_no_more_payments() public {
        uint256 id = fill(ALICE, ONE);
        redeemAs(ALICE, id);
        refused(ONE, pays(ONE, SIZE, "late", BOB), TaxisWeGate.AlreadyRedeemed.selector);
        require(gate.depositCount() == 1 && nft.balanceOf(BOB) == 0, "nothing issued");
    }

    function test_a_claim_sent_to_the_gate_is_not_backing() public {
        fill(ALICE, ONE);
        // a claim the gate did not make, on a locks contract anyone reserves on, handed to the gate
        TaxisLocks open = new TaxisLocks(relay, 1, 0, address(0));
        bytes32 stray = keccak256("stray");
        open.reserve(stray);
        bytes memory raw = pays(stray, SIZE, "coin", ALICE);
        show(raw);
        open.claim(stray, "", "", 1, raw, proofOne(raw), 1, 0);
        open.transfer(stray, address(gate));
        // the gate issues only for a lock it listed, so nothing comes of it
        refused(stray, raw, TaxisWeGate.NotListed.selector);
        require(gate.nftOf(stray) == 0 && gate.depositCount() == 1 && nft.balanceOf(ALICE) == 1, "untouched");
    }

    function test_only_the_gate_reserves_on_its_locks() public {
        // nobody can take a key on the gate's locks contract ahead of the gate, so a listing is never front-run
        bytes32 seed = keccak256("three");
        bytes32 key = outputKey(seed);
        vm.prank(BOB);
        vm.expectRevert(TaxisLocks.NotReserver.selector);
        locks.reserve(key);
        vm.expectRevert(TaxisLocks.NotReserver.selector);
        locks.reserve(key);
        shareAll(seed, key);
        require(gate.outputKeyOf(seed) == key, "listed");
    }

    function test_a_gate_takes_only_locks_that_name_it() public {
        // the setUp gate's locks name that gate, an open locks contract names nobody
        vm.expectRevert(TaxisWeGate.BadLocks.selector);
        gateOn(locks, makerList());
        TaxisLocks open = new TaxisLocks(relay, 1, 0, address(0));
        vm.expectRevert(TaxisWeGate.BadLocks.selector);
        gateOn(open, makerList());
    }

    function test_a_gate_takes_only_taproot_locks() public {
        // locks that name this gate and read another kind of output (OP_0 PUSH32, a P2WSH program): a lock's name is a
        // taproot output key, so no payment could match
        address next = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        TaxisLocks other = TaxisLocks(address(new StandInLocks(next, 0x0020)));
        vm.expectRevert(TaxisWeGate.BadLocks.selector);
        gateOn(other, makerList());
        // the same stand-in reading a taproot key is taken: it was the kind of output that was refused
        next = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        TaxisLocks same = TaxisLocks(address(new StandInLocks(next, 0x5120)));
        require(address(gateOn(same, makerList()).locks()) == address(same), "taproot locks are taken");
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
        vm.expectRevert(TaxisWeGate.Capped.selector);
        gate.finalize(id);
        // a day after the first of the two takes it
        require(gate.depositCount() == 2, "two so far");
        uint256 first = gate.depositTime(0);
        vm.warp(first + 1 days - 1);
        vm.expectRevert(TaxisWeGate.Capped.selector);
        gate.finalize(id);
        vm.warp(first + 1 days);
        mintIt(id);
        require(nft.balanceOf(BOB) == 1 && gate.depositCount() == 3, "next day");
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
        vm.expectRevert(TaxisWeGate.Capped.selector);
        gate.finalize(id);
        vm.warp(11 days - 12);
        mintIt(id);
        require(nft.balanceOf(BOB) == 1, "a day after the first two");
    }

    function test_nothing_expires() public {
        vm.warp(block.timestamp + 20 * 365 days);
        bytes32 seed = keccak256("twenty years on");
        shareAll(seed, outputKey(seed));
        require(gate.outputKeyOf(seed) == outputKey(seed), "still lists");
        uint256 id = fill(ALICE, ONE);
        require(nft.balanceOf(ALICE) == 1, "still issues");
        vm.warp(block.timestamp + 20 * 365 days);
        redeemAs(ALICE, id);
        require(nft.balanceOf(ALICE) == 0, "still redeems");
    }

    function test_the_constructor_is_checked() public {
        TaxisLocks l = locksForNext();
        vm.expectRevert(TaxisWeGate.Zero.selector);
        new TaxisWeGate(GENESIS, l, sizeList(), makerList(), GATE, words(), 0, 0, 1, terms(), version());
        // a lock is of 21 million bitcoin at most: the locks contract would refuse to issue a bigger one
        l = locksForNext();
        vm.expectRevert(TaxisWeGate.BadSize.selector);
        new TaxisWeGate(GENESIS, l, oneSize(2_100_000_000_000_001), makerList(), GATE, words(), PER_DAY, 0, 1, terms(), version());
        // the gate's key is an element of the field, every word is positive, and a lock has two makers at least
        l = locksForNext();
        vm.expectRevert(TaxisWeGate.BadGate.selector);
        new TaxisWeGate(GENESIS, l, sizeList(), makerList(), 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001, words(), PER_DAY, 0, 1, terms(), version());
        for (uint256 i; i < 9; ++i) {
            uint64[9] memory w = words();
            w[i] = 0;
            l = locksForNext();
            vm.expectRevert(TaxisWeGate.BadWords.selector);
            new TaxisWeGate(GENESIS, l, sizeList(), makerList(), GATE, w, PER_DAY, 0, 1, terms(), version());
        }
        address[] memory one = new address[](1);
        one[0] = maker(0);
        l = locksForNext();
        vm.expectRevert(TaxisWeGate.BadMakers.selector);
        new TaxisWeGate(GENESIS, l, sizeList(), one, GATE, words(), PER_DAY, 0, 1, terms(), version());
        // the network is named
        l = locksForNext();
        vm.expectRevert(TaxisGate.NoGenesis.selector);
        new TaxisWeGate(bytes32(0), l, sizeList(), makerList(), GATE, words(), PER_DAY, 0, 1, terms(), version());
    }

    // ---- what a payment's transaction must be

    /// the first transaction of a block is its coinbase, which pays no one a lock's coin
    function test_a_coinbase_position_is_refused() public {
        reserveFor(ONE, ALICE, 0);
        bytes memory raw = pays(ONE, SIZE, "coin", ALICE);
        show(raw);
        vm.expectRevert(TaxisLocks.BadTx.selector);
        gate.deposit(ONE, "", HDR, 1, raw, proofOne(raw), 0, 0);
        require(gate.depositCount() == 0, "nothing issued");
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

    function test_listed_locks_are_the_gate_s() public view {
        require(gate.outputKeyOf(SEED_ONE) == ONE && gate.outputKeyOf(SEED_TWO) == TWO, "keyed");
        (,, address r1,,) = locks.locks(ONE);
        (,, address r2,,) = locks.locks(TWO);
        require(r1 == address(gate) && r2 == address(gate), "reserved by the gate");
    }

    function test_listing_needs_every_maker() public {
        bytes32 seed = keccak256("three");
        bytes32 key = outputKey(seed);
        shareAs(0, seed, key);
        shareAs(1, seed, key);
        vm.expectRevert(TaxisWeGate.Incomplete.selector);
        gate.list(seed, key);
        // the last share without a key does not list
        shareAs(2, seed, 0);
        require(gate.outputKeyOf(seed) == 0, "not yet");
        vm.prank(BOB);
        gate.list(seed, key);
        require(gate.outputKeyOf(seed) == key, "listed by anyone");
    }

    function test_only_makers_share_and_once() public {
        bytes32 seed = keccak256("three");
        (bytes memory point, bytes memory proof) = shareOf(seed, 0);
        vm.prank(BOB);
        vm.expectRevert(TaxisWeGate.NotMaker.selector);
        gate.share(seed, point, proof, "", 0);
        vm.prank(maker(0));
        gate.share(seed, point, proof, "", 0);
        vm.prank(maker(0));
        vm.expectRevert(TaxisWeGate.AlreadyShared.selector);
        gate.share(seed, point, proof, "", 0);
    }

    function test_a_share_for_any_other_statement_is_refused() public {
        bytes32 seed = keccak256("three");
        uint256 d = scalar(seed, 0);
        bytes memory point = pointOf(d);
        bytes memory head = gate.header(seed);
        // signed over another seed's header
        refuseShare(seed, point, sign(d, challenge(gate.header(SEED_ONE), maker(0), point)), TaxisWeGate.BadShare.selector);
        // over the same header with another gate program: the first public input sits after prefix and seed
        bytes memory other = bytes.concat(head);
        other[80 + 32] = bytes1(uint8(other[80 + 32]) ^ 1);
        refuseShare(seed, point, sign(d, challenge(other, maker(0), point)), TaxisWeGate.BadShare.selector);
        // over another gate's header: the digest names the gate
        TaxisWeGate elsewhere = deployGate(makerList());
        refuseShare(seed, point, sign(d, challenge(elsewhere.header(seed), maker(0), point)), TaxisWeGate.BadShare.selector);
        // and the right one is taken
        bytes memory proof = sign(d, challenge(head, maker(0), point));
        vm.prank(maker(0));
        gate.share(seed, point, proof, "", 0);
    }

    function test_a_point_whose_scalar_is_unknown_is_refused() public {
        bytes32 seed = keccak256("three");
        // someone else's point with a proof by another key: as a point picked to cancel the others would be
        bytes memory point = pointOf(scalar(seed, 1));
        bytes memory proof = sign(scalar(seed, 0), challenge(gate.header(seed), maker(0), point));
        refuseShare(seed, point, proof, TaxisWeGate.BadShare.selector);
        // a broken signature
        (bytes memory good, bytes memory sig) = shareOf(seed, 0);
        sig[63] = bytes1(uint8(sig[63]) ^ 1);
        refuseShare(seed, good, sig, TaxisWeGate.BadShare.selector);
        // not a compressed point, and not on the curve
        refuseShare(seed, abi.encodePacked(bytes1(0x04), bytes32(good)), sig, TaxisWeGate.BadShare.selector);
        refuseShare(seed, abi.encodePacked(bytes1(0x02), bytes32(uint256(5))), sig, Secp256k1.NotOnCurve.selector);
    }

    function test_a_share_is_its_maker_s_alone() public {
        bytes32 seed = keccak256("three");
        (bytes memory point, bytes memory proof) = shareOf(seed, 0);
        vm.prank(maker(0));
        gate.share(seed, point, proof, "", 0);
        // another maker sends the same point and proof: the proof names maker 0
        vm.prank(maker(1));
        vm.expectRevert(TaxisWeGate.BadShare.selector);
        gate.share(seed, point, proof, "", 0);
        // the proof is for this seed's header, this gate and this maker: the same bytes mean nothing elsewhere
        require(gate.shareCount(seed) == 1, "only the first");
    }

    function test_two_shares_never_have_one_x() public {
        bytes32 seed = keccak256("three");
        (bytes memory point, bytes memory proof) = shareOf(seed, 0);
        vm.prank(maker(0));
        gate.share(seed, point, proof, "", 0);
        // someone who holds the first share's scalar signs for the second maker: the proof is good, the x is not new
        bytes memory again = sign(scalar(seed, 0), challenge(gate.header(seed), maker(1), point));
        vm.prank(maker(1));
        vm.expectRevert(TaxisWeGate.DuplicateShare.selector);
        gate.share(seed, point, again, "", 0);
        // and the negated point has the same x
        bytes32 px;
        assembly {
            px := mload(add(point, 33))
        }
        bytes memory flipped = abi.encodePacked(point[0] == 0x02 ? bytes1(0x03) : bytes1(0x02), px);
        bytes memory flippedProof = sign(N - scalar(seed, 0), challenge(gate.header(seed), maker(2), flipped));
        vm.prank(maker(2));
        vm.expectRevert(TaxisWeGate.DuplicateShare.selector);
        gate.share(seed, flipped, flippedProof, "", 0);
        require(gate.shareCount(seed) == 1, "the second and third were refused");
    }

    function refuseShare(bytes32 seed, bytes memory point, bytes memory proof, bytes4 why) internal {
        vm.prank(maker(0));
        vm.expectRevert(why);
        gate.share(seed, point, proof, "", 0);
    }

    function test_only_the_key_the_shares_add_up_to() public {
        bytes32 seed = keccak256("three");
        shareAll(seed, 0);
        // the untweaked sum, the key of another seed, and the right key with one share's sign flipped
        vm.expectRevert(TaxisWeGate.NotTheKey.selector);
        gate.list(seed, internalKey(seed));
        vm.expectRevert(TaxisWeGate.NotTheKey.selector);
        gate.list(seed, ONE);
        gate.list(seed, outputKey(seed));
    }

    function test_the_last_share_with_a_wrong_key_fails_whole() public {
        bytes32 seed = keccak256("three");
        shareAs(0, seed, 0);
        shareAs(1, seed, 0);
        (bytes memory point, bytes memory proof) = shareOf(seed, 2);
        vm.prank(maker(2));
        vm.expectRevert(TaxisWeGate.NotTheKey.selector);
        gate.share(seed, point, proof, "", ONE);
        require(gate.shareCount(seed) == 2, "undone");
    }

    function test_a_seed_lists_once() public {
        vm.expectRevert(TaxisWeGate.SeedListed.selector);
        gate.list(SEED_ONE, ONE);
        (bytes memory point, bytes memory proof) = shareOf(SEED_ONE, 0);
        vm.prank(maker(0));
        vm.expectRevert(TaxisWeGate.SeedListed.selector);
        gate.share(SEED_ONE, point, proof, "", 0);
    }

    /// The locks contract refuses a zero seed when it issues a lock, so a lock listed under one could be paid for and never finalized.
    function test_a_zero_seed_is_refused() public {
        (bytes memory point, bytes memory proof) = shareOf(bytes32(0), 0);
        vm.prank(maker(0));
        vm.expectRevert(TaxisWeGate.Zero.selector);
        gate.share(bytes32(0), point, proof, "ipfs://ciphertext", bytes32(0));
        assert(gate.shareCount(bytes32(0)) == 0);
    }

    function test_the_maker_set_is_checked() public {
        TaxisLocks l = locksForNext();
        vm.expectRevert(TaxisWeGate.BadMakers.selector);
        gateOn(l, new address[](0));
        address[] memory twice = makerList();
        twice[2] = twice[0];
        l = locksForNext();
        vm.expectRevert(TaxisWeGate.BadMakers.selector);
        gateOn(l, twice);
        address[] memory zero = makerList();
        zero[1] = address(0);
        l = locksForNext();
        vm.expectRevert(TaxisWeGate.BadMakers.selector);
        gateOn(l, zero);
        l = locksForNext();
        vm.expectRevert(TaxisWeGate.Zero.selector);
        new TaxisWeGate(GENESIS, l, sizeList(), makerList(), 0, words(), PER_DAY, 0, 1, terms(), version());
    }

    function test_the_gate_slot() public {
        uint256 id = fill(ALICE, ONE);
        require(gate.seedOf(ONE) == SEED_ONE && gate.redeemKeyOf(SEED_ONE) == 0, "not yet");
        redeemAs(ALICE, id);
        bytes32 slot = keccak256(abi.encode(SEED_ONE, uint256(7)));
        require(vm.load(address(gate), slot) == redeemKey(), "slot 7 holds the key, by seed");
        require(gate.redeemKeyOf(SEED_TWO) == 0, "only the redeemed lock's");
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
        bytes memory h = gate.header(SEED_ONE);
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
        require(gate.proofNonce(SEED_ONE) == 0x0000000000000000000000000000000008cadc4123784bf72d45bad5bf37791e, "nonce");
        require(nonce == hex"1e7937bfd5ba452df74b782341dcca0800000000000000000000000000000000", "nonce little-endian");
        // the digest's top 3 bits are cleared: in little-endian, the high bits of the last byte
        require(uint8(digest[31]) < 0x20, "253 bits");
        require(
            gate.gateDigest(SEED_ONE) == sha256(statementOf(address(gate), SEED_ONE)) & bytes32((uint256(1) << 253) - 1),
            "digest of S, laid out here: this kind, its length, chain 31337, gate, seed"
        );
        require(keccak256(gate.gateValues(SEED_ONE)) == keccak256(statementOf(address(gate), SEED_ONE)), "S itself");
    }

    // ---- what the NFT gate adds: the class, the vault, recipients that are contracts, the fork check ----

    /// the profile is built from these rules in this order, and the class is the vault's of it
    function test_the_class_commits_to_the_profile() public {
        bytes32 expected = keccak256(
            abi.encode(
                keccak256(
                    abi.encode(
                        "Taxis/WE/profile/v1",
                        version().kind,
                        version().lockVersion,
                        version().horizon,
                        GATE,
                        gate.VK_ROOT(),
                        keccak256(gate.headerPrefix()),
                        keccak256(abi.encodePacked(sizeList())),
                        keccak256(abi.encodePacked(makerList()))
                    )
                ),
                keccak256(
                    abi.encode(address(locks), address(relay), locks.CONFIRMATIONS(), locks.DELAY(), mintWait(), uint256(1), PER_DAY)
                ),
                keccak256(abi.encode(terms()))
            )
        );
        require(gate.PROFILE() == expected, "the profile");
        require(gate.CLASS() == gate.classOf(gate.PROFILE()), "the vault's class of it");
        require(
            gate.CLASS() == uint256(keccak256(abi.encode("Taxis/NFT/class/v1", block.chainid, address(gate), GENESIS, expected))),
            "bound to the chain, the gate and the network"
        );
        // another gate is another class, though it takes the same rules
        TaxisWeGate other = deployGate(makerList());
        require(other.CLASS() != gate.CLASS() && other.PROFILE() != gate.PROFILE(), "its own");
    }

    function test_every_nft_of_the_gate_is_of_its_class() public {
        uint256 one = fill(ALICE, ONE);
        uint256 two = fill(BOB, TWO);
        require(nft.record(one).classId == gate.CLASS() && nft.record(two).classId == gate.CLASS(), "one class");
        require(one != two, "two outpoints");
    }

    function test_the_vault_takes_the_nft_and_gives_it_to_whoever_holds_the_units() public {
        uint256 id = fill(ALICE, ONE);
        uint256 cls = gate.CLASS();
        vm.prank(ALICE);
        nft.approve(address(vault), id);
        vm.prank(ALICE);
        vault.deposit(id);
        // one unit to a satoshi, in an ERC-20 of the class
        require(nft.ownerOf(id) == address(vault) && vault.balanceOf(ALICE, cls) == SIZE, "units for satoshis");
        require(TaxisToken(vault.wrapper(cls)).decimals() == 8 && vault.lockedSats(cls) == SIZE, "8 decimals");
        // while it is in the vault nobody redeems it (the key is made first: hashing is a call too)
        bytes32 k = redeemKey();
        vm.prank(ALICE);
        vm.expectRevert(TaxisGate.NotOwner.selector);
        redeemRaw(id, k, uint64(block.timestamp + 1 days), bytes32(0), bytes32(0));
        // the units move, and whoever holds them takes the NFT out and redeems it
        vm.prank(ALICE);
        vault.safeTransferFrom(ALICE, BOB, cls, SIZE, "");
        vm.prank(BOB);
        vault.withdraw(id);
        require(nft.ownerOf(id) == BOB && vault.balanceOf(BOB, cls) == 0, "withdrawn");
        redeemAs(BOB, id);
        require(gate.redeemKeyOf(SEED_ONE) == redeemKey() && nft.balanceOf(BOB) == 0, "redeemed");
    }

    function test_a_contract_recipient_takes_the_nft_through_its_hook() public {
        reserveFor(ONE, address(sink), 0);
        deposit(ONE, pays(ONE, SIZE, "coin", address(sink)));
        require(nft.balanceOf(address(sink)) == 1 && gate.depositCount() == 1, "taken");
    }

    function test_a_recipient_that_refuses_the_nft_leaves_the_payment_shown() public {
        NftPickyReceiver picky = new NftPickyReceiver();
        reserveFor(ONE, address(picky), 0);
        bytes memory raw = pays(ONE, SIZE, "coin", address(picky));
        show(raw);
        bytes32 pid = send(ONE, raw);
        deepen(pid);
        vm.expectRevert();
        gate.finalize(pid);
        // nothing moved: still shown, the day's count and the lock as they were
        (address to,,,,,,,,,) = gate.pendingOf(pid);
        require(to == address(picky) && gate.depositCount() == 0 && gate.nftOf(ONE) == 0, "undone");
        picky.accept();
        gate.finalize(pid);
        require(nft.balanceOf(address(picky)) == 1 && gate.depositCount() == 1, "then it issues");
    }

    /// everything is recorded before the NFT goes out, so a recipient that redeems it from inside the hand-over leaves
    /// the lock issued once and redeemed once
    function test_a_recipient_may_redeem_inside_the_hand_over() public {
        NftRedeemer r = new NftRedeemer();
        reserveFor(ONE, address(r), 0);
        bytes memory raw = pays(ONE, SIZE, "coin", address(r));
        uint256 id = nft.idOf(txidOf(raw), 0);
        uint64 expiry = uint64(block.timestamp + 1 days);
        // what the owner hands over while the hook runs: the recipient is the owner, at epoch 1
        (bytes32 k, bytes32 rx, bytes32 s) = holderArgs(address(r), expiry);
        r.arm(IGateRedeem(address(gate)), k, expiry, rx, s, commits());
        deposit(ONE, raw);
        require(r.redeemed() && nft.balanceOf(address(r)) == 0, "burned inside the hook");
        require(gate.redeemKeyOf(SEED_ONE) == k && gate.nftOf(ONE) == id && gate.depositCount() == 1, "recorded once");
        refused(ONE, pays(ONE, SIZE, "again", ALICE), TaxisWeGate.AlreadyRedeemed.selector);
    }

    function test_a_lock_is_never_reserved_for_an_address_that_cannot_take_its_nft() public {
        address[5] memory no = [address(0), address(gate), address(locks), address(nft), address(vault)];
        for (uint256 i; i < no.length; ++i) {
            vm.expectRevert(TaxisWeGate.BadRecipient.selector);
            gate.reserve(ONE, no[i], 0, address(tac), type(uint256).max);
        }
        require(gate.fee() == MIN_FEE, "no fee was taken");
    }

    /// Nothing here reads which fork Ethereum is on: under mainnet's chain id, with no beacon root there to prove a
    /// fork from, reserving and redeeming go through as anywhere
    function test_reserving_and_redeeming_need_no_fork_check_on_mainnet() public {
        uint256 id = fill(ALICE, ONE);
        ChainVm(address(vm)).chainId(1);
        reserveFor(TWO, ALICE, 0);
        (address to,,) = gate.reservationOf(TWO);
        require(to == ALICE, "reserved under mainnet's chain id");
        redeemAs(ALICE, id);
        require(gate.redeemKeyOf(SEED_ONE) != 0 && gate.nftOf(ONE) == id, "and redeemed");
        ChainVm(address(vm)).chainId(31337);
    }

    /// an NFT is one per outpoint and one per seed
    function test_a_lock_issues_one_nft_whatever_is_shown_to_it() public {
        uint256 id = fill(ALICE, ONE);
        refused(ONE, pays(ONE, SIZE, "second coin", ALICE), TaxisWeGate.AlreadyMinted.selector);
        require(gate.nftOf(ONE) == id && nft.balanceOf(ALICE) == 1, "the first stays the only one");
        // the lock contract refuses a second NFT for the same seed or the same outpoint, whatever the gate asks
        TaxisLock.Record memory taken = nft.record(id);
        vm.prank(address(gate));
        vm.expectRevert(TaxisLock.InvalidLock.selector);
        nft.issue(ALICE, taken);
    }

    /// the locks contract here has no wait, so it does not look at the relay's chain; the gate does, and refuses a payment
    /// in a block the relay does not hold
    function test_a_block_the_relay_does_not_hold_is_not_shown() public {
        reserveFor(ONE, ALICE, 0);
        bytes memory raw = pays(ONE, SIZE, "coin", ALICE);
        show(raw);
        bytes32 blockHash = sha256(abi.encodePacked(sha256(HDR)));
        uint256 height = relay.tipHeight() + 1;
        relay.setSince(blockHash, 0);
        vm.expectRevert(TaxisWeGate.Interrupted.selector);
        sendAt(ONE, raw, height);
        // held again, it is shown
        relay.setSince(blockHash, 1);
        sendAt(ONE, raw, height);
    }

    /// the blocks on a payment's block count only once the relay dates them in the past. A relay that fell behind dates
    /// what it then takes in to the end of the quarantine that starts, and its dates never fall with height, so its tip's
    /// date bounds them all: while that date is ahead, the payment issues nothing, though its own block's date is
    /// unchanged and the tip is high enough
    function test_a_payment_does_not_issue_on_blocks_still_in_a_quarantine() public {
        reserveFor(ONE, ALICE, 0);
        bytes memory raw = pays(ONE, SIZE, "coin", ALICE);
        show(raw);
        bytes32 id = send(ONE, raw);
        deepen(id);
        uint256 end = block.number + 7200;
        relay.setSince(relay.tip(), end);
        vm.expectRevert(TaxisWeGate.TooSoon.selector);
        gate.finalize(id);
        vm.roll(end - 1);
        vm.expectRevert(TaxisWeGate.TooSoon.selector);
        gate.finalize(id);
        require(gate.nftOf(ONE) == 0, "nothing issued while the quarantine runs");
        vm.roll(end);
        gate.finalize(id);
        require(gate.nftOf(ONE) != 0 && nft.ownerOf(gate.nftOf(ONE)) == ALICE, "issued once it is over");
    }

    // ---- the class token: what a pool takes in the place of the NFT ----

    /// the NFT, deposited in the vault, is a unit of the gate's class for each satoshi; the units wrap into the class's
    /// ERC-20 (eight decimals, a satoshi each), move as an ERC-20, unwrap, and the NFT comes out and is redeemed, with
    /// the lock's key in the gate's slot 7
    function test_the_nft_goes_through_the_vault_as_the_classs_token_and_is_redeemed() public {
        uint256 id = fill(ALICE, ONE);
        uint256 cls = gate.CLASS();
        vm.prank(ALICE);
        nft.approve(address(vault), id);
        vm.prank(ALICE);
        vault.deposit(id);
        require(vault.balanceOf(ALICE, cls) == SIZE && nft.ownerOf(id) == address(vault), "a unit a satoshi, the NFT in escrow");
        address w = vault.wrapper(cls);
        require(w != address(0), "the class has its token");
        vm.prank(ALICE);
        vault.safeTransferFrom(ALICE, w, cls, SIZE, "");
        TaxisToken token = TaxisToken(w);
        require(token.balanceOf(ALICE) == SIZE && token.decimals() == 8 && token.classId() == cls, "txBTC, a satoshi each");
        vm.prank(ALICE);
        token.transfer(BOB, SIZE);
        vm.prank(BOB);
        token.unwrap(SIZE);
        require(vault.balanceOf(BOB, cls) == SIZE && token.totalSupply() == 0, "back to units, at BOB");
        vm.prank(BOB);
        vault.withdraw(id);
        require(nft.ownerOf(id) == BOB && vault.balanceOf(BOB, cls) == 0, "the NFT comes out to the holder of the units");
        redeemAs(BOB, id);
        require(vm.load(address(gate), keccak256(abi.encode(SEED_ONE, uint256(7)))) == redeemKey(), "the key shows in slot 7");
        require(nft.balanceOf(BOB) == 0 && vault.lockedSats(cls) == 0, "burned, nothing locked");
    }

    /// two locks of the gate's class are one token: the units of either wrap into the same ERC-20
    function test_two_locks_of_the_class_are_one_token() public {
        uint256 a = fill(ALICE, ONE);
        uint256 b = fill(BOB, TWO);
        uint256 cls = gate.CLASS();
        vm.prank(ALICE);
        nft.approve(address(vault), a);
        vm.prank(ALICE);
        vault.deposit(a);
        vm.prank(BOB);
        nft.approve(address(vault), b);
        vm.prank(BOB);
        vault.deposit(b);
        address w = vault.wrapper(cls);
        require(vault.lockedSats(cls) == 2 * uint256(SIZE) && vault.totalSupply(cls) == 2 * uint256(SIZE), "both in escrow");
        vm.prank(ALICE);
        vault.safeTransferFrom(ALICE, w, cls, SIZE, "");
        vm.prank(BOB);
        vault.safeTransferFrom(BOB, w, cls, SIZE, "");
        require(TaxisToken(w).totalSupply() == 2 * uint256(SIZE), "one token for the class");
    }
}

/// kind 1: the redeemer's key is a BIP-340 key, and the owner signs the redeem with it. The tests that are about that
/// signature, and the share the Rust maker made for kind 1's statement, are here; every other gate test is the base's.
contract TaxisWeGateKind1Test is TaxisWeGateTest {
    /// kind 1 only: the key must be a BIP-340 key and the signature its owner's
    function test_redeeming_needs_a_signature_by_the_key() public {
        uint256 id = fill(ALICE, ONE);
        uint64 expiry = uint64(block.timestamp + 1 days);
        (bytes32 k, bytes32 rx, bytes32 s) = redeemArgs(id, RD, expiry);
        // a key no BIP-340 signature can be by: no point has x = 7, so the gate could never open the lock
        vm.prank(ALICE);
        vm.expectRevert(TaxisGate.InvalidOpening.selector);
        gate.redeem(id, bytes32(uint256(7)), expiry, rx, s);
        // nor x at or above the field
        vm.prank(ALICE);
        vm.expectRevert(TaxisGate.InvalidOpening.selector);
        gate.redeem(id, bytes32(type(uint256).max), expiry, rx, s);
        // a signature by another key, or over another expiry, or with a flipped bit
        (, bytes32 rx2, bytes32 s2) = redeemArgs(id, RD + 1, expiry);
        vm.prank(ALICE);
        vm.expectRevert(TaxisGate.InvalidOpening.selector);
        gate.redeem(id, k, expiry, rx2, s2);
        vm.prank(ALICE);
        vm.expectRevert(TaxisGate.InvalidOpening.selector);
        gate.redeem(id, k, expiry + 1, rx, s);
        vm.prank(ALICE);
        vm.expectRevert(TaxisGate.InvalidOpening.selector);
        gate.redeem(id, k, expiry, rx, bytes32(uint256(s) ^ 1));
        require(nft.ownerOf(id) == ALICE && gate.redeemKeyOf(SEED_ONE) == 0, "kept");
        // the right signature is taken
        vm.prank(ALICE);
        gate.redeem(id, k, expiry, rx, s);
        require(nft.balanceOf(ALICE) == 0 && gate.redeemKeyOf(SEED_ONE) == k, "redeemed");
    }

    /// the modexp precompile (address 5) answering with nothing: the owner's redeem reverts with a reason of its own, and
    /// the NFT is kept. No chain the gate runs on lacks the precompile; this is the answer if one did
    function test_a_redeem_without_the_modexp_precompile_reverts_with_its_reason() public {
        uint256 id = fill(ALICE, ONE);
        uint64 expiry = uint64(block.timestamp + 1 days);
        (bytes32 k, bytes32 rx, bytes32 s) = redeemArgs(id, RD, expiry);
        vm.mockCall(address(5), "", "");
        vm.prank(ALICE);
        vm.expectRevert(abi.encodeWithSignature("ModexpUnavailable()"));
        gate.redeem(id, k, expiry, rx, s);
        vm.clearMockedCalls();
        require(nft.ownerOf(id) == ALICE && gate.redeemKeyOf(SEED_ONE) == 0, "kept");
        vm.prank(ALICE);
        gate.redeem(id, k, expiry, rx, s);
        require(gate.redeemKeyOf(SEED_ONE) == k, "and redeemed once the precompile answers");
    }

    /// the message the owner's key signs, built apart from `TaxisGate.ownerMessage`
    function test_the_signed_message_is_pinned() public {
        uint256 id = fill(ALICE, ONE);
        uint64 expiry = uint64(block.timestamp + 1 days);
        bytes32 k = redeemKey();
        // issued at epoch 1; the owner is who the payment named
        require(gate.ownerMessage(id, k, expiry) == ownerMsg(gate.CLASS(), SEED_ONE, ALICE, k, 1, expiry), "pinned");
        // a transfer is a new epoch and a new owner: the old signature means nothing to the new owner
        (bytes32 k2, bytes32 rx, bytes32 s) = redeemArgs(id, RD, expiry);
        vm.prank(ALICE);
        nft.transferFrom(ALICE, BOB, id);
        require(gate.ownerMessage(id, k, expiry) == ownerMsg(gate.CLASS(), SEED_ONE, BOB, k, 2, expiry), "moved on");
        vm.prank(BOB);
        vm.expectRevert(TaxisGate.InvalidOpening.selector);
        gate.redeem(id, k2, expiry, rx, s);
        redeemAs(BOB, id);
        require(gate.redeemKeyOf(SEED_ONE) == k, "the new owner redeems with a signature of their own");
    }

    // ---- a share made by the Rust maker (`tests/pool_header.rs`), from this header ----

    bytes32 constant SEED_RUST = keccak256("seed rust");

    /// prints the bytes `tests/pool_header.rs` pins: `forge test --mt test_rust_header -vvvv`
    function test_rust_header() public view returns (bytes memory) {
        return gate.header(SEED_RUST);
    }

    /// the share `tests/pool_header.rs` makes with the Rust maker's own signing (`lock::sign_share`) over the header
    /// that crate read from this gate
    function test_a_share_made_in_rust() public {
        bytes memory point = hex"026db3acb18b64f526fea70dd09fa1615f19e56a6591d0eef627543863aa99276d";
        bytes memory proof = hex"f67bfde90e31e25bd342df08bf2ec56ea472db8ed181f452fe25aa58e2652e8c957a5f26d24b8f7269103b2ecdb8048e5e5b0bae3493388620f6f1c0baba628d";
        vm.prank(maker(0));
        gate.share(SEED_RUST, point, proof, "ipfs://ciphertext", 0);
        require(gate.shareCount(SEED_RUST) == 1, "taken");
        // the same share over another seed's header is refused
        vm.prank(maker(0));
        vm.expectRevert(TaxisWeGate.BadShare.selector);
        gate.share(keccak256("another"), point, proof, "ipfs://ciphertext", 0);
    }
}
