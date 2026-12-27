// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// A pool stand-in for a gate constructor: it lists every token (ETH among them, which the gate lists at construction).
contract ListsEthPool {
    function assetOfToken(address) external pure returns (uint256) {
        return 1;
    }
}
