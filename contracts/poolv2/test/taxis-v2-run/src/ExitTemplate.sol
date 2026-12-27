// SPDX-License-Identifier: MIT
pragma solidity ^0.8.29;

/// Off-chain replay helper, with no authority over TaxisGate or Bitcoin.
/// Reconstruct a single-input, single-output, no-annex DEFAULT script-path payment.
contract ExitTemplate {
    bytes32 constant TAG = sha256("TapSighash");
    function reverse(uint value, uint n) private pure returns (uint v) {
        for (uint i = 0; i < n; ++i) v = (v << 8) | ((value >> (8 * i)) & 255);
    }
    function digest(
        bytes32 txid,
        uint32 vout,
        uint64 sats,
        bytes32 outputKey,
        bytes32 leaf,
        bytes32 K,
        uint64 fee
    ) public pure returns (bytes32) {
        require(K != 0 && fee < sats);
        return
            sha256(
                abi.encodePacked(
                    TAG,
                    TAG,
                    hex"00000200000000000000",
                    sha256(abi.encodePacked(txid, uint32(reverse(vout, 4)))),
                    sha256(abi.encodePacked(uint64(reverse(sats, 8)))),
                    sha256(abi.encodePacked(hex"225120", outputKey)),
                    sha256(hex"fdffffff"),
                    sha256(
                        abi.encodePacked(
                            uint64(reverse(sats - fee, 8)),
                            hex"225120",
                            K
                        )
                    ),
                    hex"0200000000",
                    leaf,
                    hex"00ffffffff"
                )
            );
    }
}
