// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Vm} from "forge-std/Vm.sol";

/// Compares the code at an address with a build artifact's, for DeployPoolV2's `sameCode` and `sameTaxisCode`. It is a contract
/// of its own for one reason: memory. An artifact's text is tens to hundreds of kilobytes, each JSON read copies it again, the EVM
/// prices memory by its square, and memory taken in a script's `run` is kept to the end of the run. Read in `run`'s own frame, the
/// artifacts put a mainnet run of DeployPoolV2 past forge's default gas limit for a script (2^30; measured on a local node with
/// chain id 1); read here, in a call, the memory is dropped when the call returns. It holds nothing and writes nothing. (A script
/// cannot call itself for this: forge refuses `address(this)` in a script contract. And it is in a file of its own because
/// `forge script <file>` takes a file that holds one contract.)
contract ArtifactCode {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    struct ImmutableRef {
        uint256 length;
        uint256 start;
    }

    /// Whether the code at `at` is this build's contract `name` of source `file` (as out/<file>/<name>.json has it), the bytes of
    /// its immutables (the compiler's immutableReferences) left out of the comparison.
    function sameCode(address at, string memory file, string memory name) external view returns (bool) {
        string memory json = vm.readFile(string.concat(vm.projectRoot(), "/out/", file, "/", name, ".json"));
        return _sameCode(at, vm.getDeployedCode(string.concat(file, ":", name)), json);
    }

    /// `sameCode` against another project's build under `out` (taxis/sol's: solc 0.8.39, via-IR). A file that project reaches by
    /// two import paths has its artifact under out/src/ as well; either copy is the same build.
    function sameTaxisCode(address at, string memory out, string memory file, string memory name) external view returns (bool) {
        string memory path = string.concat(out, file, "/", name, ".json");
        if (!vm.exists(path)) path = string.concat(out, "src/", file, "/", name, ".json");
        require(vm.exists(path), string.concat("no taxis/sol build of ", name, " (cd taxis/sol && forge build)"));
        string memory json = vm.readFile(path);
        return _sameCode(at, vm.parseJsonBytes(json, ".deployedBytecode.object"), json);
    }

    /// Whether `at` holds `want`, the immutables that `json` (the artifact) lists left out of the comparison.
    function _sameCode(address at, bytes memory want, string memory json) internal view returns (bool) {
        bytes memory got = at.code;
        if (got.length != want.length) return false;
        string memory refs = ".deployedBytecode.immutableReferences";
        if (vm.keyExistsJson(json, refs)) {
            string[] memory ids = vm.parseJsonKeys(json, refs);
            for (uint256 i; i < ids.length; ++i) {
                ImmutableRef[] memory r = abi.decode(vm.parseJson(json, string.concat(refs, ".", ids[i])), (ImmutableRef[]));
                bytes memory first = new bytes(r[0].length);
                for (uint256 j; j < r.length; ++j) {
                    // one immutable is one value everywhere: else what a getter returns is not what the code uses
                    for (uint256 k; k < r[j].length; ++k) {
                        if (r[j].length != r[0].length || (j != 0 && got[r[j].start + k] != first[k])) return false;
                        if (j == 0) first[k] = got[r[0].start + k];
                    }
                }
                for (uint256 j; j < r.length; ++j) {
                    for (uint256 k; k < r[j].length; ++k) {
                        got[r[j].start + k] = 0;
                        want[r[j].start + k] = 0;
                    }
                }
            }
        }
        return keccak256(got) == keccak256(want);
    }
}
