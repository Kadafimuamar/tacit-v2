// SPDX-License-Identifier: MIT
pragma solidity ^0.8.29;
import {TaxisGate, TaxisLock} from "taxis-vault/TaxisGate.sol";
/// Local-only synthetic receipt issuer. Never use to represent deposits.
contract Fixture is TaxisGate {
    constructor(bytes32 network) TaxisGate(network) {
        require(block.chainid == 31337);
    }
    function issue(
        address recipient,
        TaxisLock.Record calldata r
    ) external returns (uint256) {
        require(
            block.chainid == 31337 &&
                (r.classId == classOf(bytes32(uint256(1))) ||
                    r.classId == classOf(bytes32(uint256(2))))
        );
        return lock.issue(recipient, r);
    }
}
