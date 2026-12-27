// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ZkField as K} from "./ZkField.sol";

/// @notice Read-only data contracts (code = 0x00 || data) and the constraint-program interpreter of the zerocheck stage.
///
///         A program (e2e/zk/zkair.py, from the fork's AIR export) is one chip's constraints as a DAG: u16 inputs, u16 ops,
///         u16 roots, u16 consts, the consts (u32 each), the ops (u8 op: 0 add, 1 sub, 2 mul; u16 a; u16 b) and the roots (u16).
///         An operand below 0xF000 is a value slot (inputs first, then one slot per op in order), 0xF000 + k the k-th constant.
///         `eval` returns Σ_i alpha^(N-1-i)·root_i, the fold `eval_constraints_shard_host` does (crates/pcs/src/shard_level/
///         constraint_folder.rs:83-86, 103-109, 158-183): acc <- acc·alpha + root, in root order.
library ZkAir {
    error DataDeploy();
    error ProgramShape();

    function deploy(bytes memory data) internal returns (address a) {
        // creation code: copy the runtime (0x00 || data) and return it
        bytes memory init = abi.encodePacked(hex"61", uint16(data.length + 1), hex"80600a3d393df300", data);
        assembly ("memory-safe") {
            a := create(0, add(init, 32), mload(init))
        }
        if (a == address(0)) revert DataDeploy();
    }

    function read(address a) internal view returns (bytes memory data) {
        uint256 n = a.code.length;
        if (n == 0) return data;
        data = new bytes(n - 1);
        assembly ("memory-safe") {
            extcodecopy(a, add(data, 32), 1, sub(n, 1))
        }
    }

    /// @notice The data of a data contract made by `deploy`: reverts unless it has code and its first byte is the 0x00 prefix.
    function readData(address a) internal view returns (bytes memory data) {
        uint256 n = a.code.length;
        uint256 first;
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, 0)
            if n { extcodecopy(a, m, 0, 1) }
            first := byte(0, mload(m))
        }
        if (n == 0 || first != 0) revert DataDeploy();
        data = read(a);
    }

    /// @notice Revert unless every operand of `prog` is an input, a constant or an earlier op, every root a slot or a constant,
    ///         and every constant canonical: `eval` reads its slots unchecked.
    function check(bytes memory prog) internal pure {
        if (prog.length == 0) return;
        if (prog.length < 8) revert ProgramShape();
        uint256 nIn = (uint256(uint8(prog[0])) << 8) | uint8(prog[1]);
        uint256 nOps = (uint256(uint8(prog[2])) << 8) | uint8(prog[3]);
        uint256 nRoots = (uint256(uint8(prog[4])) << 8) | uint8(prog[5]);
        uint256 nConsts = (uint256(uint8(prog[6])) << 8) | uint8(prog[7]);
        if (prog.length != 8 + 4 * nConsts + 5 * nOps + 2 * nRoots || nIn + nOps > 0xF000) revert ProgramShape();
        for (uint256 i; i < nConsts; ++i) {
            if (_u(prog, 8 + 4 * i, 4) >= 0x7f000001) revert ProgramShape();
        }
        uint256 at = 8 + 4 * nConsts;
        for (uint256 i; i < nOps; ++i) {
            uint256 op = uint8(prog[at + 5 * i]);
            if (op > 2) revert ProgramShape();
            _operand(_u(prog, at + 5 * i + 1, 2), nIn + i, nConsts);
            _operand(_u(prog, at + 5 * i + 3, 2), nIn + i, nConsts);
        }
        at += 5 * nOps;
        for (uint256 i; i < nRoots; ++i) {
            _operand(_u(prog, at + 2 * i, 2), nIn + nOps, nConsts);
        }
    }

    function _operand(uint256 id, uint256 slots, uint256 nConsts) private pure {
        if (id < 0xF000 ? id >= slots : id - 0xF000 >= nConsts) revert ProgramShape();
    }

    function _u(bytes memory b, uint256 at, uint256 n) private pure returns (uint256 v) {
        for (uint256 i; i < n; ++i) {
            v = (v << 8) | uint8(b[at + i]);
        }
    }

    /// @param prog the program bytes
    /// @param inputs the input values (packed extension elements), exactly the program's input count
    function eval(bytes memory prog, uint256[] memory inputs, uint256 alpha) internal pure returns (uint256 acc) {
        if (prog.length == 0) return 0;
        uint256 nIn;
        uint256 nOps;
        uint256 nRoots;
        uint256 nConsts;
        assembly ("memory-safe") {
            let h := mload(add(prog, 32))
            nIn := shr(240, h)
            nOps := and(shr(224, h), 0xffff)
            nRoots := and(shr(208, h), 0xffff)
            nConsts := and(shr(192, h), 0xffff)
        }
        if (inputs.length != nIn || prog.length != 8 + 4 * nConsts + 5 * nOps + 2 * nRoots || nIn + nOps > 0xF000) {
            revert ProgramShape();
        }
        uint256[] memory consts = new uint256[](nConsts);
        uint256[] memory v = new uint256[](nIn + nOps);
        assembly ("memory-safe") {
            let src := add(prog, 40)
            for { let i := 0 } lt(i, nConsts) { i := add(i, 1) } {
                mstore(add(add(consts, 32), mul(32, i)), shr(224, mload(add(src, mul(4, i)))))
            }
            for { let i := 0 } lt(i, nIn) { i := add(i, 1) } {
                mstore(add(add(v, 32), mul(32, i)), mload(add(add(inputs, 32), mul(32, i))))
            }
        }
        uint256 at;
        assembly ("memory-safe") {
            at := add(add(prog, 40), mul(4, nConsts))
        }
        for (uint256 i; i < nOps; ++i) {
            uint256 op;
            uint256 x;
            uint256 y;
            assembly ("memory-safe") {
                let w := mload(add(at, mul(5, i)))
                op := shr(248, w)
                let ia := and(shr(232, w), 0xffff)
                let ib := and(shr(216, w), 0xffff)
                // operands are inputs, constants or earlier ops (checked by the generator; a bad slot reads zero or reverts)
                switch lt(ia, 0xf000)
                case 1 { x := mload(add(add(v, 32), mul(32, ia))) }
                default { x := mload(add(add(consts, 32), mul(32, sub(ia, 0xf000)))) }
                switch lt(ib, 0xf000)
                case 1 { y := mload(add(add(v, 32), mul(32, ib))) }
                default { y := mload(add(add(consts, 32), mul(32, sub(ib, 0xf000)))) }
            }
            uint256 r;
            if (op == 2) r = K.emul(x, y);
            else if (op == 0) r = K.eadd(x, y);
            else r = K.esub(x, y);
            v[nIn + i] = r;
        }
        assembly ("memory-safe") {
            at := add(at, mul(5, nOps))
        }
        for (uint256 i; i < nRoots; ++i) {
            uint256 id;
            assembly ("memory-safe") {
                id := shr(240, mload(add(at, mul(2, i))))
            }
            uint256 x = id < 0xF000 ? v[id] : consts[id - 0xF000];
            acc = K.eadd(K.emul(acc, alpha), x);
        }
    }
}
