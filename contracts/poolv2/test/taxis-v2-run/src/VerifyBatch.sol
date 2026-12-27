// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;
import {BridgeSP1VerifierDEV} from "./BridgeSP1VerifierDEV.sol";

/// Read-only contract creation via eth_call. Returns the code hash and a hash of every input.
contract VerifyBatch {
    constructor(bytes32 key, bytes[] memory journals, bytes[] memory proofs) {
        require(journals.length > 0 && journals.length == proofs.length);
        BridgeSP1VerifierDEV v = new BridgeSP1VerifierDEV();
        for (uint256 i; i < journals.length; ++i) {
            v.verifyProof(key, journals[i], proofs[i]);
            bytes memory changed = abi.encodePacked(journals[i], bytes1(0));
            try v.verifyProof(key, changed, proofs[i]) {
                revert("accepted modified journal");
            }
            catch (bytes memory why) {
                require(keccak256(why) == keccak256(abi.encodeWithSelector(BridgeSP1VerifierDEV.InvalidProof.selector)));
            }
        }
        bytes memory out = abi.encode(address(v).codehash, keccak256(abi.encode(key, journals, proofs)));
        assembly ("memory-safe") { return(add(out, 32), mload(out)) }
    }
}
