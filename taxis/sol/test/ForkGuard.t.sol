// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ForkGuard} from "../src/ForkGuard.sol";

interface Vm {
    function chainId(uint256) external;
    function warp(uint256) external;
    function mockCall(address, bytes calldata, bytes calldata) external;
    function expectRevert(bytes4) external;
    function readFile(string calldata) external view returns (string memory);
    function toString(uint256) external pure returns (string memory);
}

contract MainnetGuard is ForkGuard {
    function gated() external view onKnownFork {}

    function gloasEpoch() external view returns (uint256) {
        return _gloasEpoch();
    }
}

contract SepoliaGuard is ForkGuard {
    function gated() external view onKnownFork {}

    function _guarded() internal pure override returns (bool) {
        return true;
    }

    function _genesisTime() internal pure override returns (uint256) {
        return 1655733600;
    }

    function _genesisValidatorsRoot() internal pure override returns (bytes32) {
        return 0xd8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078;
    }

    function _versions() internal pure virtual override returns (bytes4, bytes4) {
        return (0x90000075, 0x90000076);
    }

    function _gloasEpoch() internal pure override returns (uint256) {
        return 353024;
    }

    function _minSlot() internal pure override returns (uint256) {
        return 0;
    }
}

/// Sepolia's constants and epochs under mainnet's version numbers: a Sepolia proof is refused only for its version
contract OtherVersionsGuard is SepoliaGuard {
    function _versions() internal pure override returns (bytes4, bytes4) {
        return (0x06000000, 0x07000000);
    }
}

/// Hoodi: another mainnet-preset network, on Gloas since epoch 143,616 with the release clients
contract HoodiGuard is ForkGuard {
    function gated() external view onKnownFork {}

    function _guarded() internal pure override returns (bool) {
        return true;
    }

    function _genesisTime() internal pure override returns (uint256) {
        return 1742213400;
    }

    function _genesisValidatorsRoot() internal pure override returns (bytes32) {
        return 0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f;
    }

    function _versions() internal pure virtual override returns (bytes4, bytes4) {
        return (0x70000910, 0x80000910);
    }

    function _gloasEpoch() internal pure virtual override returns (uint256) {
        return 143616;
    }

    function _minSlot() internal pure override returns (uint256) {
        return 0;
    }
}

/// Real vectors: a finalized Ethereum mainnet block on Fulu, and finalized Sepolia and Hoodi blocks on Gloas (made with
/// `taxis/keeper/forkguard.py proof`; the Hoodi block's next slot was missed, so its EIP-4788 key is two slots on). Only
/// the EIP-4788 lookup is mocked, to return each block's real root.
/// Hoodi's constants with one change: this guard pins Gloas at epoch 100,000, and the chain's began at 143,616
contract MovedGloasGuard is HoodiGuard {
    function _gloasEpoch() internal pure override returns (uint256) {
        return 100_000;
    }
}

/// Hoodi's constants with the fork before Gloas under another version
contract OtherFuluGuard is HoodiGuard {
    function _versions() internal pure override returns (bytes4, bytes4) {
        return (0x70000911, 0x80000910);
    }
}

contract ForkGuardTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant ROOTS = 0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02;

    uint64 constant FULU_SLOT = 15883200;
    uint64 constant GLOAS_SLOT = 11807744;
    uint256 constant FULU_TS = 1606824023 + 15883201 * 12;
    uint256 constant GLOAS_TS = 1655733600 + (uint256(GLOAS_SLOT) + 1) * 12;
    uint64 constant HOODI_SLOT = 4644320;
    uint256 constant HOODI_TS = 1742213400 + 4644322 * 12;

    MainnetGuard main_;
    SepoliaGuard sep;
    HoodiGuard hoodi;
    bytes32[] fulu;
    bytes32[] gloas;
    bytes32[] hoodiGloas;

    function setUp() public {
        main_ = new MainnetGuard();
        sep = new SepoliaGuard();
        hoodi = new HoodiGuard();
        fulu = new bytes32[](11);
        fulu[0] = bytes32(uint256(2261564242916331941866620800950935700259179388000792266395655937654553313280));
        fulu[1] = bytes32(uint256(11640013387473267053103294482766779083728710524631203365820970710469627292135));
        fulu[2] = bytes32(uint256(87006520233497902858106878040002207515052282702217369588328603501114635059200));
        fulu[3] = bytes32(uint256(68146926986048552844123274919191602050032164837462912272084590597575833562289));
        fulu[4] = bytes32(uint256(29836006088402308540062295567305148841746149261532405025329261920356348664834));
        fulu[5] = bytes32(uint256(99159031199559429037980241968899266362523543502476675222947496312399507273817));
        fulu[6] = bytes32(uint256(78671859439416016799903135229235294874159586120393446552186761976534578356940));
        fulu[7] = bytes32(uint256(30581892498151051806091379175538957622494491191100704280824392877785932232866));
        fulu[8] = bytes32(uint256(111074979150724401498489718902510117241907849106915766710041138862028350677610));
        fulu[9] = bytes32(uint256(29024017863805602197745213324829032402948613064427911353381663986040696314515));
        fulu[10] = bytes32(uint256(1411412511264560331452256576349530565951179263819035566934822797927664865023));
        gloas = new bytes32[](10);
        gloas[0] = bytes32(uint256(65133053350304119982383535043427713348761155189968714709441871293573534580736));
        gloas[1] = bytes32(uint256(69501054104537860544797978463323863325053142870044482082426074011359955578828));
        gloas[2] = bytes32(uint256(9960105230067097048623213674521213866935537701481817693466550104812124828414));
        gloas[3] = bytes32(uint256(29018811245776789532895278938645123254889654290460409905347931774682845446410));
        gloas[4] = bytes32(uint256(53829780369495846627411627701087222581063562764761107239611070774322842324764));
        gloas[5] = bytes32(uint256(43644106696522679845026319960250069543858117148343919281571606530546194186240));
        gloas[6] = bytes32(uint256(115792089237236799828680236817153930590211592503775147033940763779506559254528));
        gloas[7] = bytes32(uint256(38542004348993056912263788473703474632509346515669327509413410273187623253196));
        gloas[8] = bytes32(uint256(107585475232504501646708095394382672037517575664735337781025013746921851944700));
        gloas[9] = bytes32(uint256(113248891607670016676955327234573636561347493435160967811354104681585252420862));
        hoodiGloas = new bytes32[](10);
        hoodiGloas[0] = 0x7000091000000000000000000000000000000000000000000000000000000000;
        hoodiGloas[1] = 0xe8718cda04c99823526f992a5fbbb5948662498be22398374a76193bdc7f9f84;
        hoodiGloas[2] = 0xaca23ed04b32d7079e35b7b89cfd94f35ccadb73aeed4bb1ff0ab5c81e6311dd;
        hoodiGloas[3] = 0xc512818233b00d17103bda42fc0d9857db4f67e322ba228b3a4732ada5cdb06c;
        hoodiGloas[4] = 0x24cbae4f6c3e6e1de88bf55d8021a6ea11a1a9f09b48ccbcbeaee920031c3539;
        hoodiGloas[5] = 0x1811d86700000000000000000000000000000000000000000000000000000000;
        hoodiGloas[6] = 0xffffffffff3f0000000000000000000000000000000000000000000000000000;
        hoodiGloas[7] = 0x123156da2210dffc68181afadd62fd78ec6199aa3f0470a169224215fa77c6e3;
        hoodiGloas[8] = 0x521189d2c8a1b75403926d741b33774dfa3f0096d9e2ea7e94a86b408b7e336b;
        hoodiGloas[9] = 0xe4fa49b06ff768782a8838a9ae3df43c8871f11869d741ae78d03193425dd4b8;
    }

    function _onFulu() internal {
        vm.chainId(1);
        vm.warp(FULU_TS);
        vm.mockCall(ROOTS, abi.encode(FULU_TS), abi.encode(bytes32(uint256(56587769257532120019295733255391469959535951636145641676695452647124892674292))));
    }

    function _onHoodi() internal {
        vm.warp(HOODI_TS);
        vm.mockCall(ROOTS, abi.encode(HOODI_TS), abi.encode(0x15e5785ddccba0f6323cd9ba9ad8f1a628bb2ccb3ac608e41cd8ebb6d6944716));
    }

    function _onGloas() internal {
        vm.warp(GLOAS_TS);
        vm.mockCall(ROOTS, abi.encode(GLOAS_TS), abi.encode(bytes32(uint256(44781353655906681013593029937706127289191810082880766145705808389842834995278))));
    }

    function test_fuluRealProof() public {
        _onFulu();
        require(!main_.forkReady());
        main_.checkFork(FULU_TS, FULU_SLOT, fulu);
        require(main_.forkReady());
        main_.gated();
    }

    function test_gloasRealProof() public {
        _onGloas();
        require(!sep.forkReady());
        sep.checkFork(GLOAS_TS, GLOAS_SLOT, gloas);
        require(sep.forkReady());
        sep.gated();
    }

    function test_gloasHoodiRealProof() public {
        _onHoodi();
        require(!hoodi.forkReady());
        hoodi.checkFork(HOODI_TS, HOODI_SLOT, hoodiGloas);
        require(hoodi.forkReady());
        hoodi.gated();
    }

    /// A Gloas that began at another epoch than the pinned one, or after another fork than Fulu, does not open the
    /// guard: the gate program reads neither. The state's own fork record is in the proof, beside `current_version`.
    function test_aGloasThatBeganElsewhereKeepsTheGuardClosed() public {
        _onHoodi();
        bytes32 epoch; // SSZ uint64: little-endian, zero padded
        for (uint256 i; i < 8; ++i) {
            epoch |= bytes32(bytes1(uint8(uint256(143616) >> (8 * i)))) >> (8 * i);
        }
        require(hoodiGloas[0] == bytes32(bytes4(0x70000910)), "the first sibling is fork.previous_version");
        require(hoodiGloas[1] == sha256(abi.encodePacked(epoch, bytes32(0))), "the second holds fork.epoch = 143,616");
        MovedGloasGuard moved = new MovedGloasGuard();
        vm.expectRevert(ForkGuard.BadForkProof.selector);
        moved.checkFork(HOODI_TS, HOODI_SLOT, hoodiGloas);
        require(!moved.forkReady(), "closed: Gloas did not begin at the pinned epoch");
        vm.expectRevert(ForkGuard.ForkUnavailable.selector);
        moved.gated();
        OtherFuluGuard other = new OtherFuluGuard();
        vm.expectRevert(ForkGuard.BadForkProof.selector);
        other.checkFork(HOODI_TS, HOODI_SLOT, hoodiGloas);
        require(!other.forkReady(), "closed: Gloas did not come after the pinned fork");
    }

    function test_everyHoodiSiblingAndTheSlotAreBound() public {
        _onHoodi();
        for (uint256 i; i < 10; ++i) {
            bytes32[] memory p = hoodiGloas;
            p[i] ^= bytes32(uint256(1));
            vm.expectRevert(ForkGuard.BadForkProof.selector);
            hoodi.checkFork(HOODI_TS, HOODI_SLOT, p);
        }
        vm.expectRevert(ForkGuard.BadForkProof.selector);
        hoodi.checkFork(HOODI_TS, HOODI_SLOT + 1, hoodiGloas);
    }

    function test_closedWithoutAPass() public {
        _onFulu();
        vm.expectRevert(ForkGuard.ForkUnavailable.selector);
        main_.gated();
    }

    function test_notAppliedOffMainnet() public {
        vm.chainId(31337);
        main_.gated();
    }

    function test_aPassEndsWithItsEpoch() public {
        _onFulu();
        main_.checkFork(FULU_TS, FULU_SLOT, fulu);
        vm.warp(1606824023 + (uint256(FULU_SLOT) + 31) * 12);
        require(main_.forkReady());
        vm.warp(1606824023 + (uint256(FULU_SLOT) + 32) * 12);
        require(!main_.forkReady());
    }

    function test_anUnknownVersionIsRefused() public {
        // the same chain, epoch, layout and proof, under a guard that expects other version numbers
        _onGloas();
        OtherVersionsGuard other = new OtherVersionsGuard();
        vm.expectRevert(ForkGuard.BadForkProof.selector);
        other.checkFork(GLOAS_TS, GLOAS_SLOT, gloas);
        sep.checkFork(GLOAS_TS, GLOAS_SLOT, gloas);
    }

    /// A proof at `slot` that is right in every way the guard checks except the fork it names: `gloas_` picks the path
    /// (10 siblings and 0x07000000, or 11 and 0x06000000); the EIP-4788 root is mocked to the path's root. A Gloas
    /// one carries mainnet's fork record: Gloas after Fulu, at epoch 505,600.
    function _synthetic(uint64 slot, bool gloas_) internal returns (uint256 ts, bytes32[] memory p) {
        return _syntheticOf(slot, gloas_, 0x06000000, 505600);
    }

    function _le(uint256 v) internal pure returns (bytes32 c) {
        for (uint256 i; i < 8; ++i) {
            c |= bytes32(bytes1(uint8(v >> (8 * i)))) >> (8 * i);
        }
    }

    /// the same, a Gloas one with the fork record given: the version before it and the epoch it began at
    function _syntheticOf(uint64 slot, bool gloas_, bytes4 before, uint256 began)
        internal
        returns (uint256 ts, bytes32[] memory p)
    {
        bytes32 chunk = _le(slot);
        p = new bytes32[](gloas_ ? 10 : 11);
        for (uint256 i; i < p.length; ++i) {
            p[i] = keccak256(abi.encode("sibling", slot, i));
        }
        uint256 index;
        bytes32 node;
        if (gloas_) {
            p[0] = bytes32(before);
            p[1] = sha256(abi.encodePacked(_le(began), bytes32(0)));
            p[3] = sha256(abi.encodePacked(bytes32(0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95), chunk));
            (index, node) = (1449, bytes32(bytes4(0x07000000)));
        } else {
            p[2] = chunk;
            (index, node) = (2829, bytes32(bytes4(0x06000000)));
        }
        for (uint256 i; i < p.length; ++i) {
            node = index & 1 == 1 ? sha256(abi.encodePacked(p[i], node)) : sha256(abi.encodePacked(node, p[i]));
            index >>= 1;
        }
        ts = 1606824023 + (uint256(slot) + 1) * 12;
        vm.chainId(1);
        vm.warp(ts);
        vm.mockCall(ROOTS, abi.encode(ts), abi.encode(node));
    }

    uint64 constant GLOAS_FIRST = 505600 * 32;

    function test_beforeGloasOnlyFuluIsTaken() public {
        // the last slot of epoch 505599 that can be proven within it (its final slot's proof needs the next slot)
        uint64 slot = GLOAS_FIRST - 2;
        (uint256 ts, bytes32[] memory p) = _synthetic(slot, true);
        vm.expectRevert(ForkGuard.BadForkProof.selector);
        main_.checkFork(ts, slot, p);
        (ts, p) = _synthetic(slot, false);
        main_.checkFork(ts, slot, p);
        require(main_.forkReady());
    }

    function test_fromGloasOnlyGloasIsTaken() public {
        uint64 slot = GLOAS_FIRST;
        (uint256 ts, bytes32[] memory p) = _synthetic(slot, false);
        vm.expectRevert(ForkGuard.BadForkProof.selector);
        main_.checkFork(ts, slot, p);
        (ts, p) = _synthetic(slot, true);
        main_.checkFork(ts, slot, p);
        require(main_.forkReady());
    }

    function test_aGloasWithAnotherForkRecordIsRefusedOnMainnetsPins() public {
        uint64 slot = GLOAS_FIRST + 64;
        // Gloas that began an epoch later than the gate program's, and Gloas that came after another version than Fulu
        (uint256 ts, bytes32[] memory p) = _syntheticOf(slot, true, 0x06000000, 505601);
        vm.expectRevert(ForkGuard.BadForkProof.selector);
        main_.checkFork(ts, slot, p);
        (ts, p) = _syntheticOf(slot, true, 0x05000000, 505600);
        vm.expectRevert(ForkGuard.BadForkProof.selector);
        main_.checkFork(ts, slot, p);
        require(!main_.forkReady(), "the guard stays closed");
        (ts, p) = _syntheticOf(slot, true, 0x06000000, 505600);
        main_.checkFork(ts, slot, p);
        require(main_.forkReady(), "and opens on the record the program pins");
    }

    function test_anEpochsFinalSlotIsNeverTaken() public {
        // proving it needs the next slot's time, which is in the next epoch
        uint64 slot = GLOAS_FIRST - 1;
        for (uint256 g; g < 2; ++g) {
            (uint256 ts, bytes32[] memory p) = _synthetic(slot, g == 1);
            vm.expectRevert(ForkGuard.BadForkProof.selector);
            main_.checkFork(ts, slot, p);
        }
    }

    function test_everyFuluSiblingIsBound() public {
        _onFulu();
        for (uint256 i; i < 11; ++i) {
            bytes32[] memory p = fulu;
            p[i] ^= bytes32(uint256(1));
            vm.expectRevert(ForkGuard.BadForkProof.selector);
            main_.checkFork(FULU_TS, FULU_SLOT, p);
        }
    }

    function test_everyGloasSiblingIsBound() public {
        _onGloas();
        for (uint256 i; i < 10; ++i) {
            bytes32[] memory p = gloas;
            p[i] ^= bytes32(uint256(1));
            vm.expectRevert(ForkGuard.BadForkProof.selector);
            sep.checkFork(GLOAS_TS, GLOAS_SLOT, p);
        }
    }

    function test_theSlotIsBound() public {
        _onGloas();
        vm.expectRevert(ForkGuard.BadForkProof.selector);
        sep.checkFork(GLOAS_TS, GLOAS_SLOT - 1, gloas);
    }

    function test_aProofOfTheWrongLengthIsRefused() public {
        _onFulu();
        vm.expectRevert(ForkGuard.BadForkProof.selector);
        main_.checkFork(FULU_TS, FULU_SLOT, new bytes32[](9));
    }
}
