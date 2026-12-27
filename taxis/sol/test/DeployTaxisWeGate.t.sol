// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {TaxisLocks, IBitcoinHeaderRelay} from "../src/TaxisLocks.sol";
import {TaxisWeGate} from "../src/TaxisWeGate.sol";
import {DeployTaxisWeGate} from "../script/DeployTaxisWeGate.s.sol";
import {TaxisLock} from "taxis-vault/TaxisLock.sol";
import {TaxisVault} from "taxis-vault/TaxisVault.sol";
import {AnyBlock, StandInTac} from "./TaxisWeGate.t.sol";

interface TVm {
    function setEnv(string calldata, string calldata) external;
    function readFile(string calldata) external view returns (string memory);
    function parseJsonUint(string calldata, string calldata) external pure returns (uint256);
    function contains(string calldata, string calldata) external pure returns (bool);
    function chainId(uint256) external;
    function etch(address, bytes calldata) external;
    function warp(uint256) external;
    function expectRevert(bytes calldata) external;
    function getNonce(address) external view returns (uint64);
    function computeCreateAddress(address, uint256) external pure returns (address);
    function prank(address) external;
    function startPrank(address) external;
    function stopPrank() external;
    function load(address, bytes32) external view returns (bytes32);
    function store(address, bytes32, bytes32) external;
}

/// the script with its pins and environment stood in by fields, so a test supplies its own without the shared process environment
contract Harness is DeployTaxisWeGate {
    address who;
    address relayAt;
    address lockedAt;
    address gateAt;
    address tacAt;
    bytes32 genesisAt = 0x00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6;
    bytes32 saidGenesis;
    uint256 vkey;
    uint64[9] ws;
    address[] ms;
    mapping(string => uint256) nums;
    mapping(string => uint256) says;
    mapping(string => bool) saidSet;
    address[] saidMakers;

    function kindBurnPlain() external pure returns (uint256) { return KIND_BURN_PLAIN; }
    function kindBurnVersioned() external pure returns (uint256) { return KIND_BURN_VERSIONED; }
    function setGenesis(bytes32 g) external { genesisAt = g; }
    function sayGenesis(bytes32 g) external { saidGenesis = g; }
    function genesisPin() public view override returns (bytes32) { return genesisAt; }

    bool realRelayCheck;
    function useRealRelayCheck() external { realRelayCheck = true; }
    function _checkRelay(address r) internal view override {
        if (realRelayCheck) super._checkRelay(r);
    }
    function setDeployer(address a) external { who = a; }
    function setRelay(address a) external { relayAt = a; }
    function setLocks(address a) external { lockedAt = a; }
    function setGate(address a) external { gateAt = a; }
    function setTac(address a) external { tacAt = a; }
    function setVkey(uint256 v) external { vkey = v; }
    function setWords(uint64[9] memory w) external { ws = w; }
    function setMakers(address[] memory m) external { ms = m; }
    function setPin(string memory k, uint256 v) external { nums[k] = v; }
    function say(string memory k, uint256 v) external { says[k] = v; saidSet[k] = true; }
    function sayMakers(address[] memory m) external { saidMakers = m; }

    function deployer() public view override returns (address) { return who; }
    function gateVkeyPin() public view override returns (uint256) { return vkey; }
    function wordsPin() public view override returns (uint64[9] memory) { return ws; }
    function makersPin() public view override returns (address[] memory) { return ms; }
    function pin(string memory n) public view override returns (uint256) { return nums[n]; }
    function headerRelayPin() public pure override returns (address) { return 0x20A6ddc2C6E620c6248B5A34E85996516FDd19D0; }

    function envAddr(string memory name, address dflt) public view override returns (address) {
        bytes32 h = keccak256(bytes(name));
        if (h == keccak256("TAXIS_LOCKS") && lockedAt != address(0)) return lockedAt;
        if (h == keccak256("TAXIS_GATE") && gateAt != address(0)) return gateAt;
        if (h == keccak256("TAXIS_TAC") && tacAt != address(0)) return tacAt;
        if (h == keccak256("TAXIS_HEADER_RELAY")) return relayAt != address(0) ? relayAt : dflt;
        return dflt;
    }

    function envNum(string memory name, uint256 dflt) public view override returns (uint256) {
        bytes32 h = keccak256(bytes(name));
        string[13] memory names = [
            "SIZE", "PER_DAY", "CONFIRMATIONS", "DELAY", "GATE_VKEY", "MINT_WAIT", "MINT_CONFIRMATIONS",
            "MIN_FEE", "FEE_DOUBLING", "FEE_STEP", "KIND", "LOCK_VERSION", "HORIZON"
        ];
        for (uint256 i; i < names.length; ++i) {
            if (h == keccak256(bytes(string.concat("TAXIS_", names[i]))) && saidSet[names[i]]) return says[names[i]];
        }
        return dflt;
    }

    function envB32(string memory name, bytes32 dflt) public view override returns (bytes32) {
        if (keccak256(bytes(name)) == keccak256("TAXIS_GENESIS") && saidGenesis != bytes32(0)) return saidGenesis;
        return dflt;
    }

    function envAddrs(string memory name, address[] memory dflt) public view override returns (address[] memory) {
        if (keccak256(bytes(name)) == keccak256("TAXIS_MAKERS") && saidMakers.length != 0) return saidMakers;
        return dflt;
    }

    function envNums(string memory, uint256[] memory dflt) public pure override returns (uint256[] memory) { return dflt; }
}

/// a token at the TAC address that is not called TAC
contract WrongSymbol {
    string public constant symbol = "XYZ";
    uint8 public constant decimals = 18;
}

/// a token at the TAC address that is called TAC but is not of 18 decimals
contract WrongDecimals {
    string public constant symbol = "TAC";
    uint8 public constant decimals = 6;
}

contract DeployTaxisWeGateTest {
    TVm constant vm = TVm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    address constant DEPLOYER = address(0xD00D);
    address constant MAINNET_RELAY = 0x20A6ddc2C6E620c6248B5A34E85996516FDd19D0;
    address constant MAINNET_TAC = 0xA1313eb9f3A445606D9583bcAc3ebeB56a858279;
    uint256 constant HORIZON = 1_893_456_000;
    uint256 constant GATE = 0x00aa5d8bcd46ce0ea2d0a1b3ba1c4b1e16d6a3f2e3c7d0c2d0b1a3e1f2c3d4e5;
    /// signet's genesis block: what the harness pins, as the gate tests do
    bytes32 constant SIGNET = 0x00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6;
    bytes32 constant MAINNET_GENESIS = 0x000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f;
    bytes32 constant OTHER_GENESIS = 0x0000000000000000000000000000000000000000000000000000000000000abc;

    Harness h;
    AnyBlock relay;

    function setUp() public {
        h = new Harness();
        relay = new AnyBlock();
        h.setDeployer(DEPLOYER);
        h.setRelay(address(relay));
        h.setVkey(GATE);
        h.setWords([uint64(100), 128, 8, 8, 3, 1, 1, 64, 64]);
        h.setMakers(makers(3));
        h.setPin("KIND", 2);
        h.setPin("LOCK_VERSION", 1);
        h.setPin("HORIZON", HORIZON);
        h.setPin("SIZE", 10_000);
        h.setPin("PER_DAY", 2);
        h.setPin("CONFIRMATIONS", 6);
        h.setPin("DELAY", 36);
        h.setPin("MINT_WAIT", 1 hours);
        h.setPin("MINT_CONFIRMATIONS", 12);
        h.setTac(address(new StandInTac()));
        h.setPin("MIN_FEE", 2e18);
        h.setPin("FEE_DOUBLING", 1 days);
        h.setPin("FEE_STEP", 6 hours);
    }

    /// a variable that is set and does not parse stops the run: it is not read as "not set"
    function test_a_mistyped_variable_stops_the_run() public {
        DeployTaxisWeGate s = new DeployTaxisWeGate();
        require(s.envNum("DEPLOY_TAXIS_WE_TEST_UNSET", 7) == 7, "an unset number is the default");
        vm.setEnv("DEPLOY_TAXIS_WE_TEST_NUM", "12x");
        try s.envNum("DEPLOY_TAXIS_WE_TEST_NUM", 7) returns (uint256) {
            revert("a mistyped number was read as the default");
        } catch {}
        vm.setEnv("DEPLOY_TAXIS_WE_TEST_ADDR", "0x12345");
        try s.envAddr("DEPLOY_TAXIS_WE_TEST_ADDR", address(1)) returns (address) {
            revert("a mistyped address was read as the default");
        } catch {}
        vm.setEnv("DEPLOY_TAXIS_WE_TEST_NUM", "12");
        require(s.envNum("DEPLOY_TAXIS_WE_TEST_NUM", 7) == 12, "a number that is set is read");
    }

    function makers(uint256 n) internal pure returns (address[] memory m) {
        m = new address[](n);
        for (uint256 i; i < n; ++i) m[i] = address(uint160(0xa0 + i));
    }

    function expectFail(string memory why) internal {
        vm.expectRevert(abi.encodeWithSignature("Error(string)", why));
    }

    // ---- a test chain (31337): lands, and reads back as asked

    function test_a_fresh_run_lands_the_locks_and_the_gate_where_it_said() public {
        (address locks, address gate,) = h.run();
        TaxisWeGate g = TaxisWeGate(gate);
        require(locks == h.createAddress(DEPLOYER, 0) && gate == h.createAddress(DEPLOYER, 1), "predicted");
        require(address(g.locks()) == locks, "locks");
        require(TaxisLocks(locks).RESERVER() == gate, "reserver");
        require(g.size() == 10_000 && g.gateVkey() == GATE && g.perDay() == 2, "values");
        require(g.makerCount() == 3, "makers");
        require(TaxisLocks(locks).CONFIRMATIONS() == 6 && TaxisLocks(locks).DELAY() == 36, "depth");
        require(g.KIND() == 2 && g.LOCK_VERSION() == 1 && g.HORIZON() == HORIZON, "version");
        TaxisLock nft = g.lock();
        require(nft.network() == SIGNET && nft.gate() == gate && nft.vault() == address(g.vault()), "the NFT lock");
        require(g.CLASS() == g.classOf(g.PROFILE()), "class");
        require(vm.getNonce(DEPLOYER) == 2, "locks, gate: two transactions");
    }

    // ---- the kind of lock: 1 has no version and no horizon, 2 names both, the horizon ahead

    function test_a_kind_1_gate_has_no_version_and_no_horizon() public {
        h.setPin("KIND", 1);
        h.setPin("LOCK_VERSION", 0);
        h.setPin("HORIZON", 0);
        (, address gate,) = h.run();
        TaxisWeGate g = TaxisWeGate(gate);
        require(g.KIND() == 1 && g.LOCK_VERSION() == 0 && g.HORIZON() == 0, "kind 1");
    }

    function test_kind_1_names_no_lock_version_in_its_pins() public {
        h.setPin("KIND", 1);
        h.setPin("HORIZON", 0);
        expectFail("kind 1 has no lock version and no horizon");
        h.wiring();
    }

    function test_kind_1_names_no_horizon_in_its_pins() public {
        h.setPin("KIND", 1);
        h.setPin("LOCK_VERSION", 0);
        expectFail("kind 1 has no lock version and no horizon");
        h.wiring();
    }

    function test_kind_1_takes_no_lock_version_from_the_environment() public {
        h.setPin("KIND", 1);
        h.setPin("LOCK_VERSION", 0);
        h.setPin("HORIZON", 0);
        h.say("LOCK_VERSION", 1);
        expectFail("kind 1 has no lock version and no horizon");
        h.wiring();
    }

    function test_kind_1_takes_no_horizon_from_the_environment() public {
        h.setPin("KIND", 1);
        h.setPin("LOCK_VERSION", 0);
        h.setPin("HORIZON", 0);
        h.say("HORIZON", HORIZON);
        expectFail("kind 1 has no lock version and no horizon");
        h.wiring();
    }

    function test_a_kind_other_than_1_or_2_refuses() public {
        uint256[4] memory kinds = [uint256(0), 3, 256, (1 << 32) + 1];
        for (uint256 i; i < kinds.length; ++i) {
            h.setPin("KIND", kinds[i]);
            expectFail("TAXIS_KIND is 1 (a signed key) or 2 (a committed key)");
            h.wiring();
        }
    }

    function test_kind_2_needs_a_lock_version() public {
        h.setPin("LOCK_VERSION", 0);
        expectFail("TAXIS_LOCK_VERSION is zero or does not fit u16");
        h.wiring();
    }

    function test_a_lock_version_must_fit_u16() public {
        h.setPin("LOCK_VERSION", 65_535);
        require(h.wiring().version.lockVersion == 65_535, "the largest lands");
        h.setPin("LOCK_VERSION", 65_536);
        expectFail("TAXIS_LOCK_VERSION is zero or does not fit u16");
        h.wiring();
    }

    function test_a_horizon_must_fit_u64() public {
        h.setPin("HORIZON", uint256(type(uint64).max));
        require(h.wiring().version.horizon == type(uint64).max, "the largest lands");
        h.setPin("HORIZON", uint256(type(uint64).max) + 1);
        expectFail("TAXIS_HORIZON does not fit u64");
        h.wiring();
    }

    /// a gate is deployed only while its horizon is ahead: the block's own second is not
    function test_a_horizon_must_be_ahead() public {
        vm.warp(HORIZON);
        expectFail("TAXIS_HORIZON is not a date ahead");
        h.run();
        vm.warp(HORIZON - 1);
        (,, Harness.Wiring memory w) = h.run();
        require(w.version.horizon == HORIZON, "one second ahead lands");
    }

    function test_a_horizon_in_the_past_refuses() public {
        vm.warp(HORIZON + 1);
        expectFail("TAXIS_HORIZON is not a date ahead");
        h.run();
    }

    function test_kind_2_needs_a_horizon() public {
        h.setPin("HORIZON", 0);
        expectFail("TAXIS_HORIZON is zero: kind 2 names a date");
        h.wiring();
    }

    /// the horizon is a rule of the deploy, not of a landed gate: one is checked after its horizon has passed
    function test_a_landed_gate_is_checked_after_its_horizon() public {
        landed();
        vm.warp(HORIZON + 1);
        h.run();
    }

    // ---- the genesis: the pin, or on a test chain what the environment says

    function test_the_script_pins_bitcoin_mainnet_s_genesis() public {
        require(new DeployTaxisWeGate().genesisPin() == MAINNET_GENESIS, "mainnet's genesis block");
    }

    function test_a_test_chain_takes_the_genesis_from_the_environment() public {
        h.sayGenesis(OTHER_GENESIS);
        require(h.wiring().genesis == OTHER_GENESIS, "said");
    }

    function test_a_zero_genesis_refuses_on_a_test_chain() public {
        h.setGenesis(bytes32(0));
        expectFail("the genesis hash is zero");
        h.wiring();
    }

    // ---- the pins: on a chain that is not a test chain a zero pin refuses, and the environment may only repeat a pin

    function onMainnet() internal {
        vm.chainId(1);
        vm.etch(MAINNET_RELAY, address(relay).code);
        vm.etch(MAINNET_TAC, address(new StandInTac()).code);
        h.setTac(address(0));
        h.setRelay(address(0));
        vm.warp(1_700_000_000);
        h.setPin("DELAY", 300);
    }

    function test_a_mainnet_run_refuses_a_mock_relay() public {
        onMainnet();
        h.useRealRelayCheck();
        expectFail("the header relay's code is not the pinned relay's");
        h.wiring();
    }

    function test_a_zero_pin_refuses_off_the_test_chains() public {
        onMainnet();
        h.setPin("DELAY", 0);
        expectFail("no value is pinned in this script yet for TAXIS_DELAY");
        h.wiring();
    }

    function test_the_mainnet_run_pays_fees_in_the_pinned_token() public {
        onMainnet();
        (, address gate,) = h.run();
        require(address(TaxisWeGate(gate).feeToken()) == MAINNET_TAC, "TAC");
    }

    function test_a_zero_kind_pin_refuses_off_the_test_chains() public {
        onMainnet();
        h.setPin("KIND", 0);
        expectFail("no value is pinned in this script yet for TAXIS_KIND");
        h.wiring();
    }

    function test_a_zero_lock_version_pin_refuses_off_the_test_chains() public {
        onMainnet();
        h.setPin("LOCK_VERSION", 0);
        expectFail("no value is pinned in this script yet for TAXIS_LOCK_VERSION");
        h.wiring();
    }

    function test_a_zero_horizon_pin_refuses_off_the_test_chains() public {
        onMainnet();
        h.setPin("HORIZON", 0);
        expectFail("no value is pinned in this script yet for TAXIS_HORIZON");
        h.wiring();
    }

    function test_a_zero_genesis_pin_refuses_off_the_test_chains() public {
        onMainnet();
        h.setGenesis(bytes32(0));
        expectFail("no value is pinned in this script yet for TAXIS_GENESIS");
        h.wiring();
    }

    function test_an_environment_genesis_may_only_repeat_the_pin_off_the_test_chains() public {
        onMainnet();
        h.sayGenesis(OTHER_GENESIS);
        expectFail("TAXIS_GENESIS is not the pin in the script");
        h.wiring();
    }

    function test_a_zero_fee_pin_refuses_off_the_test_chains() public {
        onMainnet();
        h.setPin("MIN_FEE", 0);
        expectFail("no value is pinned in this script yet for TAXIS_MIN_FEE");
        h.wiring();
    }

    function test_the_token_at_the_tac_address_must_be_called_tac_on_mainnet() public {
        onMainnet();
        vm.etch(MAINNET_TAC, address(new WrongSymbol()).code);
        expectFail("the token at the TAC address is not TAC");
        h.wiring();
    }

    function test_the_token_at_the_tac_address_must_have_18_decimals_on_mainnet() public {
        onMainnet();
        vm.etch(MAINNET_TAC, address(new WrongDecimals()).code);
        expectFail("TAC's decimals");
        h.wiring();
    }

    function test_a_relay_without_canonical_times_refuses() public {
        h.setRelay(address(new StandInTac()));
        expectFail("the header relay has no canonicalSince");
        h.wiring();
    }

    function test_a_relay_with_no_code_refuses() public {
        h.setRelay(address(0xdead));
        expectFail("there is no header relay at the relay address on this chain");
        h.wiring();
    }

    function test_a_fee_token_with_no_code_refuses() public {
        h.setTac(address(0xdead));
        expectFail("there is no token at the TAC address on this chain");
        h.wiring();
    }

    function test_mainnet_gate_refuses_a_mint_wait_under_an_hour() public {
        onMainnet();
        h.setPin("MINT_WAIT", 1 hours - 1);
        vm.expectRevert(abi.encodeWithSelector(TaxisWeGate.BadWait.selector));
        h.run();
    }

    function test_mainnet_gate_refuses_fewer_than_12_mint_confirmations() public {
        onMainnet();
        h.setPin("MINT_CONFIRMATIONS", 11);
        vm.expectRevert(abi.encodeWithSelector(TaxisWeGate.BadWait.selector));
        h.run();
    }

    /// the script's pin is the vkey that taxis/gate/build-mainnet.sh rebuilds and records in mainnet-pin.json, so the two cannot drift
    function test_the_gate_vkey_pin_is_the_mainnet_builds() public {
        string memory json = vm.readFile("../gate/mainnet-pin.json");
        uint256 pin = new DeployTaxisWeGate().gateVkeyPin();
        if (vm.contains(json, '"vkey": null')) {
            // the program changed after its last pinned build: no key anywhere until build-mainnet.sh --write records one
            require(pin == 0, "GATE_VKEY_PIN is set while mainnet-pin.json has no vkey");
            return;
        }
        uint256 built = vm.parseJsonUint(json, ".vkey");
        require(built != 0, "mainnet-pin.json has no vkey");
        require(pin == built, "GATE_VKEY_PIN is not the vkey in mainnet-pin.json");
        require(built < 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001, "the vkey is not a field element");
    }

    function test_the_gate_vkey_pin_is_required_off_the_test_chains() public {
        onMainnet();
        h.setVkey(0);
        expectFail("no value is pinned in this script yet for the gate vkey");
        h.wiring();
    }

    function test_the_gate_vkey_is_required_on_a_test_chain_too() public {
        h.setVkey(0);
        expectFail("the gate vkey is zero");
        h.wiring();
    }

    function test_the_words_are_required() public {
        h.setWords([uint64(0), 0, 0, 0, 0, 0, 0, 0, 0]);
        expectFail("the encoder words are not set (they come with the wrap key)");
        h.wiring();
    }

    /// every one of the nine, not the first two only
    function test_every_word_is_required() public {
        for (uint256 i; i < 9; ++i) {
            uint64[9] memory w = [uint64(100), 128, 8, 8, 3, 1, 1, 64, 64];
            w[i] = 0;
            h.setWords(w);
            expectFail("the encoder words are not set (they come with the wrap key)");
            h.wiring();
        }
    }

    function test_an_empty_maker_set_refuses() public {
        h.setMakers(new address[](0));
        expectFail("the maker set must be 2 to 16 addresses");
        h.wiring();
    }

    /// one maker would hold the lock's whole key
    function test_one_maker_refuses() public {
        h.setMakers(makers(1));
        expectFail("the maker set must be 2 to 16 addresses");
        h.wiring();
    }

    function test_seventeen_makers_refuse() public {
        h.setMakers(makers(17));
        expectFail("the maker set must be 2 to 16 addresses");
        h.wiring();
    }

    function test_two_and_sixteen_makers_land() public {
        h.setMakers(makers(2));
        require(h.wiring().makers.length == 2, "two");
        h.setMakers(makers(16));
        require(h.wiring().makers.length == 16, "sixteen");
    }

    function test_a_zero_maker_refuses() public {
        address[] memory m = makers(3);
        m[1] = address(0);
        h.setMakers(m);
        expectFail("a maker is the zero address");
        h.wiring();
    }

    function test_a_maker_named_twice_refuses() public {
        address[] memory m = makers(3);
        m[2] = m[0];
        h.setMakers(m);
        expectFail("a maker is named twice");
        h.wiring();
    }

    function test_a_zero_daily_cap_refuses_on_every_chain() public {
        h.setPin("PER_DAY", 0);
        expectFail("TAXIS_PER_DAY is zero");
        h.wiring();
    }

    function test_a_zero_size_refuses_on_every_chain() public {
        h.setPin("SIZE", 0);
        expectFail("TAXIS_SIZE is zero or above 21 million bitcoin in sats");
        h.wiring();
    }

    function test_a_size_above_21_million_bitcoin_refuses_on_every_chain() public {
        h.setPin("SIZE", 2_100_000_000_000_001);
        expectFail("TAXIS_SIZE is zero or above 21 million bitcoin in sats");
        h.wiring();
    }

    function test_a_gate_vkey_outside_the_field_refuses() public {
        h.setVkey(0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001);
        expectFail("the gate vkey is not a field element");
        h.wiring();
    }

    function test_an_environment_value_may_only_repeat_the_pin_off_the_test_chains() public {
        onMainnet();
        h.say("SIZE", 20_000);
        expectFail("TAXIS_SIZE is not the pin in the script");
        h.wiring();
    }

    function test_an_environment_kind_may_only_repeat_the_pin_off_the_test_chains() public {
        onMainnet();
        h.say("KIND", 1);
        expectFail("TAXIS_KIND is not the pin in the script");
        h.wiring();
    }

    function test_an_environment_value_overrides_the_pin_on_a_test_chain() public {
        h.say("SIZE", 20_000);
        require(h.wiring().size == 20_000, "size");
    }

    function test_the_mainnet_run_with_every_pin_set_lands() public {
        onMainnet();
        (address locks, address gate,) = h.run();
        require(TaxisWeGate(gate).size() == 10_000, "size");
        require(TaxisLocks(locks).CONFIRMATIONS() == 6, "confirmations");
    }

    function test_mainnet_locks_refuse_fewer_than_six_confirmations() public {
        onMainnet();
        h.setPin("CONFIRMATIONS", 3);
        vm.expectRevert(abi.encodeWithSelector(TaxisLocks.Shallow.selector));
        h.run();
    }

    function test_mainnet_locks_refuse_a_delay_under_300_blocks() public {
        onMainnet();
        h.setPin("DELAY", 299);
        vm.expectRevert(abi.encodeWithSelector(TaxisLocks.Shallow.selector));
        h.run();
    }

    // ---- a landed gate is checked, not sent again: every setting it was told is read back

    function landed() internal returns (address locks, address gate, Harness.Wiring memory w) {
        (locks, gate, w) = h.run();
        h.setGate(gate);
    }

    function mismatch(string memory why) internal {
        expectFail(why);
        h.run();
    }

    function test_a_landed_gate_is_checked_against_the_wiring() public {
        landed();
        h.run();
    }

    function test_the_script_names_the_two_kinds_as_the_gate_does() public {
        (, address gate,) = landed();
        TaxisWeGate g = TaxisWeGate(gate);
        require(
            h.kindBurnPlain() == uint256(g.KIND_BURN_PLAIN()) && h.kindBurnVersioned() == uint256(g.KIND_BURN_VERSIONED()),
            "the script's kinds are the gate's"
        );
    }

    function test_a_landed_gate_of_another_size_is_refused() public {
        landed();
        h.say("SIZE", 20_000);
        mismatch("gate size");
    }

    function test_a_landed_gate_of_another_daily_cap_is_refused() public {
        landed();
        h.say("PER_DAY", 3);
        mismatch("gate perDay");
    }

    function test_a_landed_gate_of_another_mint_wait_is_refused() public {
        landed();
        h.say("MINT_WAIT", 2 hours);
        mismatch("gate MINT_WAIT");
    }

    function test_a_landed_gate_of_other_mint_confirmations_is_refused() public {
        landed();
        h.say("MINT_CONFIRMATIONS", 13);
        mismatch("gate MINT_CONFIRMATIONS");
    }

    function test_landed_locks_of_another_depth_are_refused() public {
        landed();
        h.say("CONFIRMATIONS", 7);
        mismatch("locks CONFIRMATIONS");
    }

    function test_landed_locks_of_another_delay_are_refused() public {
        landed();
        h.say("DELAY", 37);
        mismatch("locks DELAY");
    }

    function test_landed_locks_of_another_relay_are_refused() public {
        landed();
        h.setRelay(address(new AnyBlock()));
        mismatch("locks relay");
    }

    function test_a_landed_gate_of_another_vkey_is_refused() public {
        landed();
        h.setVkey(GATE + 1);
        mismatch("gate gateVkey");
    }

    function test_a_landed_gate_of_another_lock_version_is_refused() public {
        landed();
        h.say("LOCK_VERSION", 3);
        mismatch("gate version");
    }

    function test_a_landed_gate_of_another_horizon_is_refused() public {
        landed();
        h.say("HORIZON", HORIZON + 1);
        mismatch("gate version");
    }

    function test_a_landed_gate_of_another_kind_is_refused() public {
        landed();
        h.setPin("LOCK_VERSION", 0);
        h.setPin("HORIZON", 0);
        h.say("KIND", 1);
        mismatch("gate version");
    }

    /// the fee token and the terms of the fee are immutables of the gate, deployed for good: a landed gate is held to
    /// every one of them (the next four tests), and there is no admin whose change could excuse a difference
    function test_a_landed_gate_of_another_fee_token_is_refused() public {
        landed();
        h.setTac(address(new StandInTac()));
        mismatch("gate fee token");
    }

    function test_a_landed_gate_of_another_least_fee_is_refused() public {
        landed();
        h.say("MIN_FEE", 3e18);
        mismatch("gate minFee");
    }

    function test_a_landed_gate_of_another_fee_doubling_is_refused() public {
        landed();
        h.say("FEE_DOUBLING", 2 days);
        mismatch("gate feeDoubling");
    }

    function test_a_landed_gate_of_another_fee_step_is_refused() public {
        landed();
        h.say("FEE_STEP", 7 hours);
        mismatch("gate feeStep");
    }

    function test_a_landed_gate_of_more_makers_is_refused() public {
        landed();
        h.sayMakers(makers(4));
        mismatch("gate maker count");
    }

    /// each place of the set, not the first only
    function test_a_landed_gate_of_other_makers_is_refused() public {
        landed();
        for (uint256 i; i < 3; ++i) {
            address[] memory m = makers(3);
            m[i] = address(0xff);
            h.sayMakers(m);
            mismatch("gate makers");
        }
    }

    /// each of the nine words, not the first only
    function test_a_landed_gate_of_other_words_is_refused() public {
        landed();
        for (uint256 i; i < 9; ++i) {
            uint64[9] memory w = [uint64(100), 128, 8, 8, 3, 1, 1, 64, 64];
            w[i] += 1;
            h.setWords(w);
            mismatch("gate header words");
        }
    }

    function test_a_landed_gate_of_another_network_is_refused() public {
        landed();
        h.sayGenesis(OTHER_GENESIS);
        mismatch("the NFT lock is of another network than the genesis asked for");
    }

    // ---- code that is not this build's, and the contracts the gate made for itself

    function flip(address target) internal {
        bytes memory c = target.code;
        c[0] = bytes1(uint8(c[0]) ^ 1);
        vm.etch(target, c);
    }

    function test_a_gate_of_other_code_is_refused() public {
        (address locks, address gate, Harness.Wiring memory w) = landed();
        flip(gate);
        expectFail("gate code is not this build's TaxisWeGate");
        h.check(gate, locks, w);
    }

    function test_locks_of_other_code_are_refused() public {
        (address locks, address gate, Harness.Wiring memory w) = landed();
        flip(locks);
        expectFail("locks code is not this build's TaxisLocks");
        h.check(gate, locks, w);
    }

    function test_an_nft_lock_of_other_code_is_refused() public {
        (address locks, address gate, Harness.Wiring memory w) = landed();
        flip(address(TaxisWeGate(gate).lock()));
        expectFail("NFT lock code is not this build's TaxisLock");
        h.check(gate, locks, w);
    }

    function test_a_vault_of_other_code_is_refused() public {
        (address locks, address gate, Harness.Wiring memory w) = landed();
        flip(address(TaxisWeGate(gate).vault()));
        expectFail("vault code is not this build's TaxisVault");
        h.check(gate, locks, w);
    }

    function test_a_gate_or_locks_that_are_not_on_chain_are_refused() public {
        (address locks, address gate, Harness.Wiring memory w) = landed();
        expectFail("the gate or its locks are not on chain");
        h.check(address(0xdead), locks, w);
        expectFail("the gate or its locks are not on chain");
        h.check(gate, address(0xdead), w);
    }

    /// this build's NFT lock code, but the lock of another gate
    function test_an_nft_lock_of_another_gate_is_refused() public {
        (address locks, address gate, Harness.Wiring memory w) = landed();
        TaxisLock other = new TaxisLock(SIGNET);
        vm.etch(address(TaxisWeGate(gate).lock()), address(other).code);
        expectFail("the NFT lock is not tied to this gate and its vault");
        h.check(gate, locks, w);
    }

    /// this build's NFT lock, tied to the gate, but to another vault
    function test_an_nft_lock_of_another_vault_is_refused() public {
        (address locks, address gate, Harness.Wiring memory w) = landed();
        address nft = address(TaxisWeGate(gate).lock());
        bytes32 vaultWord = bytes32(uint256(uint160(address(TaxisWeGate(gate).vault()))));
        bool found;
        for (uint256 s; s < 16 && !found; ++s) {
            if (vm.load(nft, bytes32(s)) == vaultWord) {
                vm.store(nft, bytes32(s), bytes32(uint256(0xbeef)));
                found = true;
            }
        }
        require(found, "the vault's slot");
        expectFail("the NFT lock is not tied to this gate and its vault");
        h.check(gate, locks, w);
    }

    /// every occurrence in `target`'s code of the word `from` (its low `size` bytes, as an immutable holds them) made `to`
    function patch(address target, bytes32 from, bytes32 to, uint256 size) internal {
        bytes memory c = target.code;
        uint256 hits;
        for (uint256 i; i + size <= c.length; ++i) {
            bool same = true;
            for (uint256 k; k < size && same; ++k) same = c[i + k] == from[32 - size + k];
            if (!same) continue;
            for (uint256 k; k < size; ++k) c[i + k] = to[32 - size + k];
            ++hits;
        }
        require(hits != 0, "the word is not in the code");
        vm.etch(target, c);
    }

    /// this build's vault code, but tied to another NFT lock
    function test_a_vault_of_another_nft_lock_is_refused() public {
        (address locks, address gate, Harness.Wiring memory w) = landed();
        address vault = address(TaxisWeGate(gate).vault());
        patch(vault, bytes32(uint256(uint160(address(TaxisWeGate(gate).lock())))), bytes32(uint256(0xbeef)), 20);
        expectFail("the vault is not tied to the gate's NFT lock");
        h.check(gate, locks, w);
    }

    function test_a_wrapper_implementation_of_other_code_is_refused() public {
        (address locks, address gate, Harness.Wiring memory w) = landed();
        flip(TaxisVault(address(TaxisWeGate(gate).vault())).implementation());
        expectFail("wrapper implementation code is not this build's TaxisToken");
        h.check(gate, locks, w);
    }

    /// this build's wrapper code, but tied to another vault
    function test_a_wrapper_implementation_of_another_vault_is_refused() public {
        (address locks, address gate, Harness.Wiring memory w) = landed();
        address vault = address(TaxisWeGate(gate).vault());
        address impl = TaxisVault(vault).implementation();
        patch(impl, bytes32(uint256(uint160(vault))), bytes32(uint256(0xbeef)), 20);
        expectFail("the wrapper implementation is not tied to the vault");
        h.check(gate, locks, w);
    }

    /// this build's gate code whose profile is not the one its wiring gives
    function test_a_gate_of_another_profile_is_refused() public {
        (address locks, address gate, Harness.Wiring memory w) = landed();
        patch(gate, TaxisWeGate(gate).PROFILE(), keccak256("another profile"), 32);
        expectFail("gate profile");
        h.check(gate, locks, w);
    }

    /// the class is of the chain it was made on
    function test_a_gate_checked_on_another_chain_is_refused() public {
        (address locks, address gate, Harness.Wiring memory w) = landed();
        vm.chainId(5);
        expectFail("gate class");
        h.check(gate, locks, w);
    }

    function test_same_code_leaves_out_the_immutables_and_nothing_else() public {
        TaxisLocks a = new TaxisLocks(IBitcoinHeaderRelay(address(relay)), 6, 36, address(0xA1));
        TaxisLocks b = new TaxisLocks(IBitcoinHeaderRelay(address(new AnyBlock())), 7, 40, address(0xB2));
        require(h.sameCode(address(a), "TaxisLocks.sol", "TaxisLocks"), "a");
        require(h.sameCode(address(b), "TaxisLocks.sol", "TaxisLocks"), "b: other immutables, the same code");
        require(!h.sameCode(address(relay), "TaxisLocks.sol", "TaxisLocks"), "another contract");
        flip(address(a));
        require(!h.sameCode(address(a), "TaxisLocks.sol", "TaxisLocks"), "a changed byte");
    }

    // ---- a landed gate is checked only when named, and a run that stopped is taken up

    function test_a_named_gate_without_code_refuses() public {
        h.setGate(address(0xdead));
        expectFail("TAXIS_GATE has no code on this chain");
        h.run();
    }

    function test_a_run_that_stopped_after_the_locks_is_taken_up() public {
        address gate = h.createAddress(DEPLOYER, 1); // locks at 0, gate at 1
        vm.startPrank(DEPLOYER);
        address locks = address(new TaxisLocks(IBitcoinHeaderRelay(address(relay)), 6, 36, gate));
        vm.stopPrank();
        h.setLocks(locks);
        (address l2, address g2,) = h.run();
        require(l2 == locks && g2 == gate, "taken up at the predicted gate");
        require(vm.getNonce(DEPLOYER) == 2, "two transactions in all");
    }

    function test_locks_that_reserve_for_another_gate_refuse() public {
        vm.startPrank(DEPLOYER);
        address locks = address(new TaxisLocks(IBitcoinHeaderRelay(address(relay)), 6, 36, address(0xBAD)));
        vm.stopPrank();
        h.setLocks(locks);
        expectFail("TAXIS_LOCKS does not reserve for the gate this nonce predicts");
        h.run();
    }

    /// locks that reserve for the gate at a later nonce than the deployer's next
    function test_locks_that_reserve_for_a_later_nonce_refuse() public {
        vm.startPrank(DEPLOYER);
        address locks = address(new TaxisLocks(IBitcoinHeaderRelay(address(relay)), 6, 36, h.createAddress(DEPLOYER, 2)));
        vm.stopPrank();
        h.setLocks(locks);
        expectFail("TAXIS_LOCKS does not reserve for the gate this nonce predicts");
        h.run();
    }

    function test_named_locks_without_code_refuse() public {
        h.setLocks(address(0xdead));
        expectFail("TAXIS_LOCKS has no code on this chain");
        h.run();
    }

    function test_a_run_lands_taproot_locks_and_this_build_s_gate() public {
        (address locks, address gate, Harness.Wiring memory w) = h.run();
        require(TaxisLocks(locks).PROGRAM() == bytes2(0x5120), "taproot locks");
        require(h.sameCode(gate, "TaxisWeGate.sol", "TaxisWeGate"), "gate code");
        require(h.sameCode(locks, "TaxisLocks.sol", "TaxisLocks"), "locks code");
        h.check(gate, locks, w);
    }

    /// the gate leaves room under the code size limits, so a change that grows it past them fails here and not at a deploy:
    /// the runtime (EIP-170) and the creation code with its constructor arguments, about a kilobyte (EIP-3860)
    function test_the_gate_fits_the_code_size_limits() public {
        (, address flat,) = h.run();
        require(flat.code.length <= 24_576, "the gate's runtime is over EIP-170");
        require(type(TaxisWeGate).creationCode.length + 1_024 <= 49_152, "the gate's creation code is over EIP-3860");
    }

    function test_the_create_address_matches_the_vm() public view {
        uint256[9] memory ns = [uint256(0), 1, 2, 127, 128, 255, 256, 65535, 65536];
        for (uint256 i; i < ns.length; ++i) {
            require(h.createAddress(DEPLOYER, ns[i]) == vm.computeCreateAddress(DEPLOYER, ns[i]), "rlp");
        }
        require(h.createAddress(DEPLOYER, 16_777_216) == vm.computeCreateAddress(DEPLOYER, 16_777_216), "rlp 2^24");
    }
}
