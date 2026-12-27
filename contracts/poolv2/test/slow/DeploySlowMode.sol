// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ZkStack} from "../../script/ZkStack.sol";

interface IH72Info {
    function verifier() external view returns (address);
    function PROFILE() external view returns (bytes32);
}

interface ILegInfo {
    function SHRINK() external view returns (address);
    function SHRINK_CODEHASH() external view returns (bytes32);
}

interface IDualInfo {
    function bls() external view returns (address);
    function garnish() external view returns (address);
    function slow() external view returns (address);
    function PROFILE() external view returns (bytes32);
    function GARNISH_RUNTIME() external view returns (bytes32);
    function fastOff() external view returns (bool);
}

interface IPoolInfo {
    function verifier() external view returns (address);
    function hasher() external view returns (address);
}

/// @notice TEST HARNESS, not a deploy path (the one deploy path is script/DeployPoolV2.s.sol). Lands slow mode's stack the
///         way the slow-mode tests and their real-proof fixtures need it, all through the CREATE2 factory, so every address
///         follows from the fixture, the salt and the init code:
///
///           `deploy`:     the zk stream (script/ZkStack.sol), the reference Hardened72 over it (test/reference) and on request
///                         the Poseidon2 hasher and an ETH-only ShieldedPoolV2 over that Hardened72;
///           `deployDual`: the same zk stream, then a BLS12-381 verifier (`blsInit`), garnish v2, DualMode over all three and
///                         on request the hasher and an ETH-only ShieldedPoolV2 over DualMode.
///
///         The real proofs under ziren-fri72/ziren-proving-run commit batch ids for the addresses these land, which is why
///         the tests deploy this way and not through DeployPoolV2's CREATE3 suite.
contract DeploySlowMode is ZkStack {
    uint256 internal constant ETH = 0x3cba71e1114af183cdeacc6b8457a474d17529fd28704480ca799d0d03126f34;
    uint256 internal constant UNIT = 1e10;

    struct Stack {
        address[6] stages; // S0..S5 (S5 = ZkWhirStage)
        address[4] segs;
        address stream;
        address hardened72;
        address leg; // Hardened72's ZirenBlockVerifier (created by its constructor)
        address h2;
        address h3;
        address climb;
        address hasher;
        address pool;
        // deployDual only (else 0): fast mode's two legs, the combined verifier and its own hash-only leg
        address bls;
        address garnish;
        address dual;
        address dualLeg;
    }

    /// The development BLS verifier's creation code (test/TransactVerifierDEV.sol: one local contribution, tests only).
    function dualBlsInit(bool live) public view returns (bytes memory) {
        require(!live, "DeploySlowMode is a test harness: the live BLS verifier is DeployPoolV2's ceremony verifier");
        return vm.getCode("out/TransactVerifierDEV.sol/TransactVerifierDEV.json");
    }

    function _zk(Stack memory st, string memory dir, bytes32 s) internal {
        Zk memory z = _landZk(dir, s);
        st.stages = z.stages;
        st.segs = z.segs;
        st.stream = z.stream;
    }

    /// @notice One pool, two modes: the zk stream, then the BLS verifier (`blsInit`), the garnish v2,
    ///         DualMode(bls, garnish, stream, stream.codehash) and on request the hasher and a ShieldedPoolV2 over DualMode.
    function deployDual(string memory dir, bytes32 s, bytes memory blsInit, bool withPool) public returns (Stack memory st) {
        _zk(st, dir, s);
        _dual(st, blsInit);
        if (withPool) _pool(st, st.dual, "ShieldedPoolV2 (verifier DualMode)");
    }

    /// @notice The zk stream, the reference Hardened72 over it and on request the hasher and a pool over Hardened72.
    function deploy(string memory dir, bytes32 s, bool withPool) public returns (Stack memory st) {
        _zk(st, dir, s);
        _hardened(st);
        if (withPool) _pool(st, st.hardened72, "ShieldedPoolV2 (verifier Hardened72)");
    }

    /// The garnish v2 runtime (smoke/garnish.bin, pinned by its hash) behind a minimal copy-and-return constructor: the same
    /// init code as DeployPoolV2.garnishInit.
    function garnishInit() public view returns (bytes memory) {
        bytes memory raw = vm.readFileBinary("smoke/garnish.bin");
        require(keccak256(raw) == 0xa51445daf63ded3eb032e45644c0256e875f32b0816fa19e9eadf5696677e685, "wrong garnish v2 runtime");
        return abi.encodePacked(hex"61", uint16(raw.length), hex"80600a5f395ff3", raw);
    }

    /// DualMode's canary for the BLS verifier made by `blsInit`: the development key's smoke proof, else the sealed key's.
    function canaryOf(bytes memory blsInit) public view returns (bytes memory proof, uint256[8] memory pub) {
        bool dev = keccak256(blsInit) == keccak256(vm.getCode("out/TransactVerifierDEV.sol/TransactVerifierDEV.json"));
        string memory json = vm.readFile(dev ? "test/fixtures/smoke-dev.json" : "smoke/transact-proof.json");
        proof = vm.parseJsonBytes(json, ".proof");
        uint256[] memory p = vm.parseJsonUintArray(json, ".pub");
        require(proof.length == 512 && p.length == 8, "canary: a 512-byte proof and eight words");
        for (uint256 i; i < 8; ++i) pub[i] = p[i];
    }

    function _dual(Stack memory st, bytes memory blsInit) internal {
        st.bls = _land2("BLS12-381 Groth16 verifier (fast)", blsInit);
        st.garnish = _land2("garnish v2 (fast)", garnishInit());
        (bytes memory proof, uint256[8] memory pub) = canaryOf(blsInit);
        st.dual = _land2(
            "DualMode",
            bytes.concat(
                _code("DualMode.sol", "DualMode"),
                abi.encode(st.bls, st.garnish, st.stream, st.stream.codehash, proof, pub)
            )
        );
        IDualInfo d = IDualInfo(st.dual);
        st.dualLeg = d.slow();
        require(d.bls() == st.bls && d.garnish() == st.garnish, "DualMode fast legs");
        require(st.garnish.codehash == d.GARNISH_RUNTIME(), "garnish v2 runtime");
        require(ILegInfo(st.dualLeg).SHRINK() == st.stream, "DualMode leg SHRINK");
        require(ILegInfo(st.dualLeg).SHRINK_CODEHASH() == st.stream.codehash, "DualMode leg SHRINK_CODEHASH");
        require(d.PROFILE() == keccak256("Tacit/PoolV2/FRI72/v2"), "DualMode PROFILE");
        require(!d.fastOff(), "DualMode fast mode");
        pins.push(Pin("ZirenBlockVerifier (made by DualMode)", st.dualLeg, bytes32(0), st.dualLeg.codehash));
    }

    function _hardened(Stack memory st) internal {
        st.hardened72 =
            _land2("Hardened72", bytes.concat(_code("Hardened72.sol", "Hardened72"), abi.encode(st.stream, st.stream.codehash)));
        st.leg = IH72Info(st.hardened72).verifier();
        require(ILegInfo(st.leg).SHRINK() == st.stream, "leg SHRINK");
        require(ILegInfo(st.leg).SHRINK_CODEHASH() == st.stream.codehash, "leg SHRINK_CODEHASH");
        require(IH72Info(st.hardened72).PROFILE() == keccak256("Tacit/PoolV2/FRI72/v1"), "PROFILE");
        pins.push(Pin("ZirenBlockVerifier (made by Hardened72)", st.leg, bytes32(0), st.leg.codehash));
    }

    function _pool(Stack memory st, address verifier, string memory name) internal {
        st.h2 = _land2("Poseidon2H2", _code("Poseidon2Parts.sol", "Poseidon2H2"));
        st.h3 = _land2("Poseidon2H3", _code("Poseidon2Parts.sol", "Poseidon2H3"));
        st.climb = _land2("Poseidon2Climb", _code("Poseidon2Parts.sol", "Poseidon2Climb"));
        st.hasher = _land2(
            "Poseidon2Hasher", bytes.concat(_code("Poseidon2Hasher.sol", "Poseidon2Hasher"), abi.encode(st.h2, st.h3, st.climb))
        );
        // ShieldedPoolV2.AssetConfig[] = [(ETH, address(0), UNIT)]: v1's tETH id, as DeployPoolV2 lists it
        bytes memory assets = abi.encode(verifier, st.hasher, _ethOnly());
        st.pool = _land2(name, bytes.concat(_code("ShieldedPoolV2.sol", "ShieldedPoolV2"), assets));
        require(IPoolInfo(st.pool).verifier() == verifier && IPoolInfo(st.pool).hasher() == st.hasher, "pool wiring");
    }

    struct AssetConfig {
        uint256 id;
        address token;
        uint256 unit;
    }

    function _ethOnly() internal pure returns (AssetConfig[] memory a) {
        a = new AssetConfig[](1);
        a[0] = AssetConfig(ETH, address(0), UNIT);
    }
}
