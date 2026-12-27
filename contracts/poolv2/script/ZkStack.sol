// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script, console2} from "forge-std/Script.sol";

/// `ZkGkrStage.carryBytes()`: the byte length of the state S1 hands on to the later stages.
interface IGkrCarry {
    function carryBytes() external view returns (uint256);
}

/// The four segment contracts `ZkWhirStage` routes `run` to.
interface IWhirRouter {
    function SEG0() external view returns (address);
    function SEG1() external view returns (address);
    function SEG2() external view returns (address);
    function SEG3() external view returns (address);
}

/// The key material `ZkStatementStage` holds: the guest program's key digest and the recursion key root (eight words each)
/// and the shrink key's Merkle root.
interface IStatement {
    function zkmVkDigest() external view returns (uint256[8] memory);
    function vkRoot() external view returns (uint256[8] memory);
    function VK_ROOT_HASH() external view returns (bytes32);
}

/// @notice Lands slow mode's hash-only verifier entry, the Ziren zk shrink stream, in order:
///
///           S0 ZkStatementStage, S1 ZkGkrStage, S2's AIR data contracts and S2 ZkZerocheckStage, S3 ZkReductionStage,
///           S4 ZkJaggedEvalStage, ZkWhirSeg0..3 and S5 ZkWhirStage (the four segments behind one router), ZkShrinkStream.
///
///         The zk contracts are the sources in the `vendor/` folder `vendorTag` names; `foundry.toml` builds them with via-IR.
///         Their constructor arguments come from the fixture directory (`fixture.json`; `stream/shape.json` is only checked for
///         a nonzero `packet_bytes`), from the addresses of contracts landed before and S1's `carryBytes()`, and from
///         `GKR_BETA_SEED_DIM`, the one argument typed here. S2's machine table and AIR programs land as ZkAir data contracts
///         (`_airInit`, the creation code of `ZkAir.deploy`).
///
///         Everything lands through the permissionless CREATE2 factory (0x4e59b448...), so each address is a function of its
///         init code (creation code + constructor arguments) and the salt alone: an address names exactly what was deployed,
///         storage written by its constructor included. The stream holds the six stage addresses as immutables, so the
///         stream's code hash fixes the whole chain stream -> stage addresses -> stage init code, and anyone can recompute it.
///         None of the landed contracts has an owner, a setter or an upgrade path. A rerun finds what an earlier run landed.
abstract contract ZkStack is Script {
    /// The permissionless CREATE2 factory: a call carrying `salt || init code` creates the contract and returns its 20-byte
    /// address.
    address internal constant FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    /// Number of beta seed challenges the GKR transcript samples: log2 of the next power of two at or above the widest
    /// lookup's value count plus one. S2 refuses a lookup with more than 2^GKR_BETA_SEED_DIM - 1 values.
    uint256 internal constant GKR_BETA_SEED_DIM = 3;

    /// EIP-7825's per-transaction gas cap.
    uint256 internal constant TX_CAP = 16_777_216;
    /// EIP-3860's init code size limit in bytes.
    uint256 internal constant MAX_INITCODE = 49_152;

    /// The constructor arguments of every ZkWhirSeg: the fixture's `s5_params` with the machine geometry and the GKR carry
    /// length.
    struct WhirParams {
        uint256 maxLogRows;
        uint256 gkrCarry;
        uint256 gkrI;
        uint256 gkrBsd;
        uint256 logDense;
        uint256 lsh;
        bytes32 prepRoot;
        uint256 prepRows;
        uint256 mainRows;
        uint256 jaggedOffset;
        uint256 blindOffset;
        uint256 startRate;
        uint256[3] rates;
        uint256[3] queries;
        uint256 finalQueries;
        uint256 ood;
        uint256 batchPow;
        uint256 foldPow;
        uint256 queryPow;
        uint256 finalPow;
        uint256 gammaStarPow;
    }

    /// The landed zk stack: the six stages S0..S5, the four WHIR segments behind S5, and the stream.
    struct Zk {
        address[6] stages; // S0..S5 (S5 = ZkWhirStage)
        address[4] segs;
        address stream;
    }

    /// One landed contract: its address, the hash of the init code it was created from, and its runtime code hash.
    struct Pin {
        string name;
        address at;
        bytes32 initHash;
        bytes32 codeHash;
    }

    /// What one deploy transaction costs: init code bytes, execution gas of the factory call, and the gas the transaction is
    /// billed, an estimate and not a receipt: the larger of 21,000 + calldata gas (4 per zero byte, 16 per other byte) +
    /// execution gas, and the EIP-7623 floor of 21,000 + 10 per token (a zero byte is one token, any other byte four).
    struct Cost {
        string name;
        uint256 initBytes;
        uint256 execGas;
        uint256 txGas;
    }

    /// The pins of the last `_landZk` run: one per contract, landed or found, in landing order.
    Pin[] internal pins;
    /// One entry per contract the last `_landZk` run deployed; a contract already on chain adds none.
    Cost[] internal costs;
    /// When true, `_land2` skips the transaction gas cap and init code limit checks, for a local node started with those limits
    /// off. Only `setAllowOverLimits`, which works on chain 31337 alone, sets it.
    bool public allowOverLimits;
    /// The CREATE2 salt of the last `_landZk` run.
    bytes32 internal salt;

    /// Sets `allowOverLimits`. Anyone may call it; it reverts on any chain but 31337.
    function setAllowOverLimits(bool on) external {
        require(block.chainid == 31337, "chain 31337 only");
        allowOverLimits = on;
    }

    /// The number of contracts the last `_landZk` run deployed (see `Cost`).
    function costCount() external view returns (uint256) {
        return costs.length;
    }

    /// The cost of the `i`-th contract that run deployed.
    function costAt(uint256 i) external view returns (Cost memory) {
        return costs[i];
    }

    /// The number of pins of the last `_landZk` run: one per contract of the stack.
    function pinCount() external view returns (uint256) {
        return pins.length;
    }

    /// The `i`-th pin of that run, in landing order.
    function pinAt(uint256 i) external view returns (Pin memory) {
        return pins[i];
    }

    /// @notice Lands the zk stack described by `<dir>/fixture.json` and `<dir>/stream/shape.json` under CREATE2 salt `s`:
    ///         deploys each contract not yet at its address, records a pin for every contract, and checks that S0 holds the
    ///         fixture's key.
    function _landZk(string memory dir, bytes32 s) internal returns (Zk memory z) {
        salt = s;
        delete pins;
        delete costs;
        // read into memory, not stored: as contract storage the fixture would cost hundreds of millions of gas
        string memory j = vm.readFile(string.concat(dir, "/fixture.json"));
        _stages(z, j);
        _whir(z, j);
        _stream(z, j, vm.readFile(string.concat(dir, "/stream/shape.json")));
    }

    /// The address the CREATE2 factory gives `init` under the current salt.
    function predict2(bytes memory init) public view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), FACTORY, salt, keccak256(init))))));
    }

    /// @dev The gas a transaction with calldata `data` and `exec` execution gas is billed: see `Cost`.
    function _txGas(bytes memory data, uint256 exec) internal pure returns (uint256) {
        uint256 zeros;
        for (uint256 i; i < data.length; i++) if (data[i] == 0) zeros++;
        uint256 standard = 21_000 + 4 * zeros + 16 * (data.length - zeros) + exec;
        uint256 floor = 21_000 + 10 * (zeros + 4 * (data.length - zeros));
        return standard > floor ? standard : floor;
    }

    /// @dev Creates `init` through the factory unless code already sits at its CREATE2 address, records a pin and, for a new
    ///      deployment, a cost, and returns the address. Reverts if the factory is missing, its call fails or answers another
    ///      address, or the address holds no code afterwards; and, unless `allowOverLimits`, if the init code is over
    ///      `MAX_INITCODE` or the estimated transaction gas is over `TX_CAP`.
    function _land2(string memory name, bytes memory init) internal returns (address a) {
        require(FACTORY.code.length != 0, "no CREATE2 factory at 0x4e59b448... on this chain");
        a = predict2(init);
        if (a.code.length == 0) {
            bytes memory data = abi.encodePacked(salt, init);
            uint256 g = gasleft();
            (bool ok, bytes memory ret) = FACTORY.call(data);
            uint256 exec = g - gasleft();
            require(ok && ret.length == 20 && address(bytes20(ret)) == a, string.concat(name, ": CREATE2 failed"));
            uint256 txGas = _txGas(data, exec);
            costs.push(Cost(name, init.length, exec, txGas));
            console2.log(string.concat(name, ": init ", vm.toString(init.length), " B, tx gas ~", vm.toString(txGas)));
            if (!allowOverLimits) {
                require(init.length <= MAX_INITCODE, string.concat(name, ": init code over EIP-3860's 49,152 bytes"));
                require(txGas <= TX_CAP, string.concat(name, ": deploy transaction over EIP-7825's 16,777,216 gas"));
            }
        }
        require(a.code.length != 0, string.concat(name, ": no code"));
        pins.push(Pin(name, a, keccak256(init), a.codehash));
    }

    /// @dev The creation code of `name` from this build's artifact `out/<file>/<name>.json`. The vendored zk contracts are
    ///      built under their own via-IR compiler profile (see `foundry.toml`).
    function _code(string memory file, string memory name) internal view returns (bytes memory c) {
        c = vm.getCode(string.concat("out/", file, "/", name, ".json"));
        require(c.length != 0, name);
    }

    function _u8(string memory j, string memory key) internal pure returns (uint256[8] memory a) {
        uint256[] memory v = vm.parseJsonUintArray(j, key);
        require(v.length == 8, key);
        for (uint256 i; i < 8; ++i) a[i] = v[i];
    }

    function _uint(string memory j, string memory key) internal pure returns (uint256) {
        return vm.parseJsonUint(j, key);
    }

    /// @dev The creation code of a ZkAir data contract, the same bytes as `ZkAir.deploy` in the vendored `lib/ZkAir.sol`: it
    ///      copies and returns the runtime `0x00 || data`, whose first byte is STOP, so the data is never executed. Landing it
    ///      through the factory instead of `ZkAir.deploy`'s plain CREATE makes the address depend on the init code, not on the
    ///      creator's nonce.
    ///      The runtime's length is a 2-byte PUSH2, so data of 65,535 bytes or more is refused.
    function _airInit(bytes memory data) internal pure returns (bytes memory init) {
        require(data.length < 0xFFFF, "ZkAir data too long for PUSH2");
        init = abi.encodePacked(hex"61", uint16(data.length + 1), hex"80600a3d393df300", data);
    }

    /// @dev Lands S2's machine table and one data contract per chip program, none for a chip with an empty program (its entry
    ///      stays address(0)).
    function _s2Data(string memory j) internal returns (address machineAddr, address[] memory progAddrs) {
        machineAddr = _land2("S2 data: machine", _airInit(vm.parseJsonBytes(j, ".s2_machine")));
        bytes[] memory progs = vm.parseJsonBytesArray(j, ".s2_programs");
        progAddrs = new address[](progs.length);
        for (uint256 i; i < progs.length; ++i) {
            if (progs[i].length != 0) {
                progAddrs[i] = _land2(string.concat("S2 data: program ", vm.toString(i)), _airInit(progs[i]));
            }
        }
    }

    /// @dev Lands S0 to S4 and S2's data contracts. S3 and S4 take the carry length S1 reports as a constructor argument.
    function _stages(Zk memory z, string memory j) internal {
        z.stages[0] = _land2(
            "S0 ZkStatementStage",
            bytes.concat(
                _code("ZkStatementStage.sol", "ZkStatementStage"),
                abi.encode(
                    vm.parseJsonBytes32(j, ".vk_root"), _uint(j, ".pc_start"), _uint(j, ".pv_first"), _u8(j, ".zkm_vk_digest"),
                    _u8(j, ".vk_root8"), vm.parseJsonBytes(j, ".chip_obs")
                )
            )
        );
        z.stages[1] = _land2(
            "S1 ZkGkrStage",
            bytes.concat(
                _code("ZkGkrStage.sol", "ZkGkrStage"), abi.encode(_uint(j, ".i_vars"), _uint(j, ".max_log_rows"), GKR_BETA_SEED_DIM)
            )
        );
        (address machineAddr, address[] memory progAddrs) = _s2Data(j);
        z.stages[2] = _land2(
            "S2 ZkZerocheckStage",
            bytes.concat(
                _code("ZkZerocheckStage.sol", "ZkZerocheckStage"),
                abi.encode(_uint(j, ".i_vars"), _uint(j, ".max_log_rows"), GKR_BETA_SEED_DIM, machineAddr, progAddrs)
            )
        );
        uint256 gc = IGkrCarry(z.stages[1]).carryBytes();
        uint256[] memory pads = vm.parseJsonUintArray(j, ".s3_pads");
        require(pads.length == 2, "s3_pads");
        z.stages[3] = _land2(
            "S3 ZkReductionStage",
            bytes.concat(
                _code("ZkReductionStage.sol", "ZkReductionStage"),
                abi.encode(
                    _uint(j, ".max_log_rows"), gc, vm.parseJsonBytes32(j, ".s3_prep_root"), vm.parseJsonUintArray(j, ".s3_prep"),
                    vm.parseJsonUintArray(j, ".s3_main"), [pads[0], pads[1]], _uint(j, ".s3_col_vars"), _uint(j, ".s3_log_dense")
                )
            )
        );
        z.stages[4] = _land2(
            "S4 ZkJaggedEvalStage",
            bytes.concat(
                _code("ZkJaggedEvalStage.sol", "ZkJaggedEvalStage"),
                abi.encode(_uint(j, ".max_log_rows"), gc, _groups(j), _uint(j, ".s3_col_vars"), _uint(j, ".s3_log_dense"))
            )
        );
    }

    /// @dev `s3_groups` as (row count, column count) pairs, the column groups S4 derives its offsets from.
    function _groups(string memory j) internal pure returns (uint256[2][] memory g) {
        uint256[][] memory raw = abi.decode(vm.parseJson(j, ".s3_groups"), (uint256[][]));
        g = new uint256[2][](raw.length);
        for (uint256 i; i < raw.length; ++i) {
            require(raw[i].length == 2, "s3_groups");
            g[i] = [raw[i][0], raw[i][1]];
        }
    }

    /// @dev The WHIR segments' parameters: the fixture's `s5_params` (three rates, three query counts, five proof-of-work
    ///      parameters), the machine geometry and the GKR carry length `gc`.
    function _whirParams(string memory j, uint256 gc) internal pure returns (WhirParams memory w) {
        uint256[] memory rates = vm.parseJsonUintArray(j, ".s5_params.rates");
        uint256[] memory qs = vm.parseJsonUintArray(j, ".s5_params.queries");
        uint256[] memory pows = vm.parseJsonUintArray(j, ".s5_params.pows");
        require(rates.length == 3 && qs.length == 3 && pows.length == 5, "s5_params");
        w.maxLogRows = _uint(j, ".max_log_rows");
        w.gkrCarry = gc;
        w.gkrI = _uint(j, ".i_vars");
        w.gkrBsd = GKR_BETA_SEED_DIM;
        w.logDense = _uint(j, ".s3_log_dense");
        w.lsh = _uint(j, ".s5_params.lsh");
        w.prepRoot = vm.parseJsonBytes32(j, ".s5_params.prep_root");
        w.prepRows = _uint(j, ".s5_params.prep_rows");
        w.mainRows = _uint(j, ".s5_params.main_rows");
        w.jaggedOffset = _uint(j, ".s5_params.jagged_offset");
        w.blindOffset = _uint(j, ".s5_params.blind_offset");
        w.startRate = _uint(j, ".s5_params.start_rate");
        w.rates = [rates[0], rates[1], rates[2]];
        w.queries = [qs[0], qs[1], qs[2]];
        w.finalQueries = _uint(j, ".s5_params.final_queries");
        w.ood = _uint(j, ".s5_params.ood");
        (w.batchPow, w.foldPow, w.queryPow, w.finalPow) = (pows[0], pows[1], pows[2], pows[3]);
        w.gammaStarPow = pows[4];
    }

    /// @dev Lands the four WHIR segments with the same parameters, then the router over them, and checks the router names
    ///      those segments.
    function _whir(Zk memory z, string memory j) internal {
        bytes memory args = abi.encode(_whirParams(j, IGkrCarry(z.stages[1]).carryBytes()));
        z.segs[0] = _land2("S5 ZkWhirSeg0", bytes.concat(_code("ZkWhirSeg0.sol", "ZkWhirSeg0"), args));
        z.segs[1] = _land2("S5 ZkWhirSeg1", bytes.concat(_code("ZkWhirSeg1.sol", "ZkWhirSeg1"), args));
        z.segs[2] = _land2("S5 ZkWhirSeg2", bytes.concat(_code("ZkWhirSeg2.sol", "ZkWhirSeg2"), args));
        z.segs[3] = _land2("S5 ZkWhirSeg3", bytes.concat(_code("ZkWhirSeg3.sol", "ZkWhirSeg3"), args));
        z.stages[5] = _land2("S5 ZkWhirStage", bytes.concat(_code("ZkWhirStage.sol", "ZkWhirStage"), abi.encode(z.segs)));
        IWhirRouter r = IWhirRouter(z.stages[5]);
        require(
            r.SEG0() == z.segs[0] && r.SEG1() == z.segs[1] && r.SEG2() == z.segs[2] && r.SEG3() == z.segs[3],
            "ZkWhirStage segments"
        );
    }

    /// @dev Lands the stream over the six stages and checks that S0 holds the fixture's program key digest, recursion key
    ///      root and shrink key root.
    function _stream(Zk memory z, string memory j, string memory shape) internal {
        z.stream = _land2("ZkShrinkStream", bytes.concat(_code("ZkShrinkStream.sol", "ZkShrinkStream"), abi.encode(z.stages)));
        // The stream's constructor reverts BadShape unless the plan and the six stages' shapes hash to the SHAPE_HASH compiled
        // into it, so nothing here re-checks the stages' parameters; shape.json only has to name a nonempty packet.
        require(vm.parseJsonUint(shape, ".packet_bytes") != 0, "stream shape.json");
        // S0 holds the fixture's program key and key roots
        IStatement s0 = IStatement(z.stages[0]);
        require(keccak256(abi.encode(s0.zkmVkDigest())) == keccak256(abi.encode(_u8(j, ".zkm_vk_digest"))), "S0 zkm_vk_digest");
        require(keccak256(abi.encode(s0.vkRoot())) == keccak256(abi.encode(_u8(j, ".vk_root8"))), "S0 vk_root");
        require(s0.VK_ROOT_HASH() == vm.parseJsonBytes32(j, ".vk_root"), "S0 key root");
    }

    /// Reverts unless the pins file at `path` lists this run's pins: the same count and, at each index, the same name, address,
    /// init code hash and code hash.
    function checkPins(string memory path) public view {
        string memory j = vm.readFile(path);
        require(vm.parseJsonUint(j, ".count") == pins.length, "pins: count");
        for (uint256 i; i < pins.length; ++i) {
            string memory k = string.concat(".pins[", vm.toString(i), "]");
            Pin memory p = pins[i];
            require(
                keccak256(bytes(vm.parseJsonString(j, string.concat(k, ".name")))) == keccak256(bytes(p.name)),
                string.concat("pins: name ", p.name)
            );
            require(vm.parseJsonAddress(j, string.concat(k, ".address")) == p.at, string.concat("pins: address ", p.name));
            require(vm.parseJsonBytes32(j, string.concat(k, ".initCodeHash")) == p.initHash, string.concat("pins: init ", p.name));
            require(vm.parseJsonBytes32(j, string.concat(k, ".codeHash")) == p.codeHash, string.concat("pins: code ", p.name));
        }
        console2.log("pins match:", pins.length);
    }

    /// Writes this run's pins to the JSON file at `path`, with `note` (what the rows are), the vendor tag, factory, salt,
    /// fixture directory `dir` and the `zkm_vk_digest` read from `dir/fixture.json`.
    function writePins(string memory path, string memory dir, string memory note) public {
        string memory j = vm.readFile(string.concat(dir, "/fixture.json"));
        string memory arr = "[";
        for (uint256 i; i < pins.length; ++i) {
            Pin memory p = pins[i];
            string memory o = string.concat(
                '{"name":"', p.name, '","address":"', vm.toString(p.at), '","initCodeHash":"', vm.toString(p.initHash),
                '","codeHash":"', vm.toString(p.codeHash), '"}'
            );
            arr = string.concat(arr, i == 0 ? "" : ",", o);
        }
        arr = string.concat(arr, "]");
        string memory doc = string.concat(
            '{"note":"', note, '","vendor":"', vendorTag(), '","factory":"', vm.toString(FACTORY), '","salt":"', vm.toString(salt),
            '","fixture":"', dir,
            '","zkmVkDigest":"', vm.toString(abi.encode(_u8(j, ".zkm_vk_digest"))), '","count":', vm.toString(pins.length),
            ',"pins":', arr, "}"
        );
        vm.writeFile(path, doc);
        console2.log("pins written:", path);
    }

    /// The name of the vendored folder under `vendor/` the zk contracts are built from; `writePins` records it.
    function vendorTag() public pure virtual returns (string memory) {
        return "zk-stages-4e76d7aa8";
    }
}
