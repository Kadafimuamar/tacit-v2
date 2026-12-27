// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Vm} from "forge-std/Vm.sol";

/// TEST ONLY: one proof each BLS verifier of the tests accepts, with its eight words, for DualMode's canary.
library Canary {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// BenchBLS (a benchmark key): the BLS part of the real fast proof for garnish job 0.
    function benchProof() internal view returns (bytes memory) {
        return _cut(vm.readFileBinary("test/fixtures/garnish/fast-0.bin"), 0);
    }

    function benchPub() internal view returns (uint256[8] memory pub) {
        bytes memory raw = vm.parseBytes(vm.trim(vm.readFile("test/fixtures/garnish/job-0.pub")));
        require(raw.length == 256, "job-0.pub is not eight words");
        for (uint256 i; i < 8; ++i) {
            uint256 w;
            assembly ("memory-safe") {
                w := mload(add(add(raw, 32), mul(i, 32)))
            }
            pub[i] = w;
        }
    }

    /// TransactVerifierDEV (the development key): the deploy script's development smoke proof.
    function devProof() internal view returns (bytes memory) {
        return vm.parseJsonBytes(vm.readFile("test/fixtures/smoke-dev.json"), ".proof");
    }

    function devPub() internal view returns (uint256[8] memory) {
        return _words(vm.readFile("test/fixtures/smoke-dev.json"));
    }

    /// TransactVerifier (the sealed ceremony key): the deploy's own canary, smoke/transact-proof.json, a spend of two notes
    /// with all eight public words set (tools/pool-v2/make-canary-proof.mjs).
    function mainnetProof() internal view returns (bytes memory) {
        return vm.parseJsonBytes(vm.readFile("smoke/transact-proof.json"), ".proof");
    }

    function mainnetPub() internal view returns (uint256[8] memory) {
        return _words(vm.readFile("smoke/transact-proof.json"));
    }

    /// TransactVerifier (the sealed ceremony key): the BLS part of the recorded real spend, after its mode byte (one note
    /// in: word 3 is zero, so this one is no canary on chain id 1).
    function sealedProof() internal view returns (bytes memory) {
        return _cut(vm.parseJsonBytes(vm.readFile("test/fixtures/fast-real/t1.json"), ".proof"), 1);
    }

    function sealedPub() internal view returns (uint256[8] memory) {
        return _words(vm.readFile("test/fixtures/fast-real/t1.json"));
    }

    function _words(string memory json) private pure returns (uint256[8] memory pub) {
        uint256[] memory a = vm.parseJsonUintArray(json, ".pub");
        require(a.length == 8, "pub is not eight words");
        for (uint256 i; i < 8; ++i) pub[i] = a[i];
    }

    /// the 512 bytes of `b` from `from` on
    function _cut(bytes memory b, uint256 from) private pure returns (bytes memory out) {
        require(b.length >= from + 512, "no 512 bytes there");
        out = new bytes(512);
        for (uint256 i; i < 512; ++i) out[i] = b[from + i];
    }
}
