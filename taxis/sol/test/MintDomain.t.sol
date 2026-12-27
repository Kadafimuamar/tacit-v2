// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {TaxisLocks, IBitcoinHeaderRelay} from "../src/TaxisLocks.sol";
import {Vm, ChainVm, AnyBlock} from "./TaxisWeGate.t.sol";

interface RollVm {
    function roll(uint256) external;
}

/// The payment memo's domain as one known answer that every builder of a payment is pinned to: the Rust crate
/// (`taxis/tests/pay.rs`, `mint_domain` and `mint_script`) and the JavaScript tools (`tests/taxis-tools.test.mjs`,
/// `mintDomain` and `mintScript` of `dapp/praxis/signet/gate.js`) carry the same hex strings as below. Here the real
/// `TaxisLocks`, deployed at chain id 1 for the reserver `0x0102...14`, gives that domain, and takes the two scripts
/// those builders print (`show` returns the account and the reference they name), and refuses what the builders made
/// before the domain was in them.
///
/// The domain is `sha256("tacit-taxis/mint" ‖ chain id as 8 bytes, big-endian ‖ reserver as 20 bytes)[:16]`. Made
/// independently of every implementation:
///   python3 -c 'import hashlib,struct;print(hashlib.sha256(b"tacit-taxis/mint"+struct.pack(">Q",1)+bytes(range(1,21))).digest()[:16].hex())'
contract MintDomainTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    address constant RESERVER = address(bytes20(hex"0102030405060708090a0b0c0d0e0f1011121314"));
    bytes16 constant DOMAIN = bytes16(hex"d880913e2d3d0c5354e906016d3d51cd");
    address constant ACCOUNT = address(0xa11ce);
    bytes32 constant REF = bytes32(hex"1111111111111111111111111111111111111111111111111111111111111111");
    bytes32 constant KEY = keccak256("a lock");

    /// 6a, a push of 42 bytes, TXMINT, the domain, the account; and with a 32-byte reference, a push of 74
    bytes constant SCRIPT = hex"6a2a54584d494e54d880913e2d3d0c5354e906016d3d51cd00000000000000000000000000000000000a11ce";
    bytes constant SCRIPT_REF =
        hex"6a4a54584d494e54d880913e2d3d0c5354e906016d3d51cd00000000000000000000000000000000000a11ce1111111111111111111111111111111111111111111111111111111111111111";
    /// what `taxis pay-script` and `mintScript` built before they carried the domain, and the old tag
    bytes constant OLD_SCRIPT = hex"6a1a50584d494e5400000000000000000000000000000000000a11ce";
    bytes constant OLD_SCRIPT_REF =
        hex"6a3a50584d494e5400000000000000000000000000000000000a11ce1111111111111111111111111111111111111111111111111111111111111111";
    /// the new tag with no domain; the old tag with the new layout; another chain id (2); another reserver (0x0102...15)
    bytes constant NO_DOMAIN = hex"6a1a54584d494e5400000000000000000000000000000000000a11ce";
    bytes constant OLD_TAG = hex"6a2a50584d494e54d880913e2d3d0c5354e906016d3d51cd00000000000000000000000000000000000a11ce";
    bytes constant CHAIN_TWO = hex"6a2a54584d494e54e9c8b75d624c030282b83a73f9f1f4a900000000000000000000000000000000000a11ce";
    bytes constant OTHER_RESERVER = hex"6a2a54584d494e54342b186133debf0d4c78c866fa753c9600000000000000000000000000000000000a11ce";

    /// the first transaction of the block a payment is shown in: a coinbase
    bytes constant COINBASE = hex"01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0451010151ffffffff0100f2052a01000000015100000000";

    AnyBlock relay;
    TaxisLocks locks;

    function setUp() public {
        ChainVm(address(vm)).chainId(1);
        relay = new AnyBlock();
        // the least depth and wait Ethereum mainnet takes
        locks = new TaxisLocks(IBitcoinHeaderRelay(address(relay)), 6, 300, RESERVER);
        RollVm(address(vm)).roll(1000);
        vm.prank(RESERVER);
        locks.reserve(KEY);
    }

    function test_the_domain_is_the_known_answer() public {
        require(locks.mintDomain() == DOMAIN, "chain id 1 and the reserver 0x0102..14");
        // the preimage as `mintDomain` documents it
        require(DOMAIN == bytes16(sha256(abi.encodePacked("tacit-taxis/mint", bytes8(uint64(1)), RESERVER))), "preimage");
        // a domain is one chain's and one reserver's
        ChainVm(address(vm)).chainId(2);
        require(locks.mintDomain() == bytes16(hex"e9c8b75d624c030282b83a73f9f1f4a9"), "chain id 2");
        ChainVm(address(vm)).chainId(1);
        TaxisLocks other = new TaxisLocks(
            IBitcoinHeaderRelay(address(relay)), 6, 300, address(bytes20(hex"0102030405060708090a0b0c0d0e0f1011121315"))
        );
        require(other.mintDomain() == bytes16(hex"342b186133debf0d4c78c866fa753c96"), "reserver 0x0102..15");
        // the strings the builders pin are the contract's own domain between the tag and the account
        require(keccak256(SCRIPT) == keccak256(abi.encodePacked(hex"6a2a", "TXMINT", locks.mintDomain(), ACCOUNT)), "script");
        require(
            keccak256(SCRIPT_REF) == keccak256(abi.encodePacked(hex"6a4a", "TXMINT", locks.mintDomain(), ACCOUNT, REF)),
            "script with a reference"
        );
    }

    function test_the_scripts_of_the_known_answer_are_accepted() public {
        (address to, bytes32 ref) = shown(payment("plain", SCRIPT));
        require(to == ACCOUNT && ref == 0, "no reference");
        (to, ref) = shown(payment("with a reference", SCRIPT_REF));
        require(to == ACCOUNT && ref == REF, "with a reference");
    }

    /// the payments the tools made before the domain was in them mint nothing, whatever the tag
    function test_the_old_scripts_are_refused() public {
        refused(payment("old", OLD_SCRIPT));
        refused(payment("old with a reference", OLD_SCRIPT_REF));
        refused(payment("new tag, no domain", NO_DOMAIN));
        refused(payment("old tag, with the domain", OLD_TAG));
    }

    /// a domain made for another chain or another reserver is refused, as the contract on this chain keeps its own
    function test_a_script_for_another_chain_or_reserver_is_refused() public {
        refused(payment("chain 2", CHAIN_TWO));
        refused(payment("reserver 15", OTHER_RESERVER));
    }

    /// the pool counts every output that has the shape of a mint script, whatever its domain: a second one, even one made
    /// for another chain, leaves the payment with none
    function test_two_mint_scripts_are_refused_whatever_their_domains() public {
        bytes[] memory twice = new bytes[](2);
        twice[0] = SCRIPT;
        twice[1] = SCRIPT;
        refused(payment("twice", twice));
        twice[1] = SCRIPT_REF;
        refused(payment("with a reference too", twice));
        twice[1] = CHAIN_TWO;
        refused(payment("and one for another chain", twice));
        twice[1] = OLD_SCRIPT;
        // a script of the old length has not the shape: it is not counted, and the other one mints
        (address to,) = shown(payment("and an old one", twice));
        require(to == ACCOUNT, "the old script is not a second mint script");
    }

    /// a zero account mints nothing, and so does a zero domain
    function test_a_zero_account_or_domain_is_refused() public {
        refused(payment("zero account", abi.encodePacked(hex"6a2a", "TXMINT", DOMAIN, address(0))));
        refused(payment("zero domain", abi.encodePacked(hex"6a2a", "TXMINT", bytes16(0), ACCOUNT)));
    }

    /// the same reserver on the chains the tools default to: the contract takes the chain id when it is asked
    function test_the_domain_on_sepolia_and_a_local_node() public {
        ChainVm(address(vm)).chainId(11155111);
        require(locks.mintDomain() == bytes16(hex"0d9f1495812919115f1369a854d4cb3f"), "Sepolia");
        ChainVm(address(vm)).chainId(31337);
        require(locks.mintDomain() == bytes16(hex"9abcc81b67036c6a63be5203899128cb"), "a local node");
    }

    /// what the tools read by eth_call (`SELECTOR.mintDomain` of gate.js): the selector, and the answer, a bytes16, which
    /// is the first half of one word with the second half zero
    function test_the_tools_read_the_domain_by_eth_call() public view {
        require(bytes4(keccak256("mintDomain()")) == 0x68a5372a, "the selector");
        (bool ok, bytes memory answer) = address(locks).staticcall(abi.encodeWithSelector(0x68a5372a));
        require(ok && answer.length == 32, "one word");
        require(bytes32(answer) == bytes32(DOMAIN), "the domain, then zeros");
    }

    // ---- a payment of 10,000 sats to KEY, output 0, and the OP_RETURN, output 1; alone in its block with a coinbase

    function payment(string memory coin, bytes memory script) internal pure returns (bytes memory) {
        bytes[] memory scripts = new bytes[](1);
        scripts[0] = script;
        return payment(coin, scripts);
    }

    /// the lock, then an output of nothing for each script
    function payment(string memory coin, bytes[] memory scripts) internal pure returns (bytes memory raw) {
        raw = abi.encodePacked(
            hex"02000000", hex"01", keccak256(bytes(coin)), hex"00000000", hex"00", hex"ffffffff",
            bytes1(uint8(1 + scripts.length)), hex"1027000000000000", hex"225120", KEY
        );
        for (uint256 i; i < scripts.length; ++i) {
            raw = abi.encodePacked(raw, bytes8(0), bytes1(uint8(scripts[i].length)), scripts[i]);
        }
        raw = abi.encodePacked(raw, hex"00000000");
    }

    /// the block's merkle root at the relay, and the proof `show` takes
    function place(bytes memory raw) internal returns (bytes memory proof) {
        bytes32 txid = sha256(abi.encodePacked(sha256(raw)));
        bytes32 coinbaseTxid = sha256(abi.encodePacked(sha256(COINBASE)));
        relay.set(sha256(abi.encodePacked(sha256(abi.encodePacked(coinbaseTxid, txid)))));
        bytes32[] memory path = new bytes32[](1);
        bytes32[] memory coinbasePath = new bytes32[](1);
        path[0] = coinbaseTxid;
        coinbasePath[0] = txid;
        return abi.encode(path, COINBASE, coinbasePath);
    }

    function shown(bytes memory raw) internal returns (address to, bytes32 ref) {
        bytes memory proof = place(raw);
        vm.prank(RESERVER);
        (,, to, ref,) = locks.show(KEY, "", new bytes(7 * 80), 100, raw, proof, 1, 0);
    }

    function refused(bytes memory raw) internal {
        bytes memory proof = place(raw);
        vm.prank(RESERVER);
        vm.expectRevert(TaxisLocks.NoMint.selector);
        locks.show(KEY, "", new bytes(7 * 80), 100, raw, proof, 1, 0);
    }
}
