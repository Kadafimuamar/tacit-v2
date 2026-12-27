// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {ZirenBlockVerifier, IZirenProofVerifier} from "../../src/ZirenBlockVerifier.sol";

/// Audit: the scan `ZirenBlockVerifier`'s constructor runs over the slow leg's entry (ZirenBlockVerifier.sol: the constructor and `_runsOnlyItself`).
/// The entry's code hash is recorded for good, so the scan is what says that code can neither remove itself nor run another
/// contract's code as itself. Each case below is a few bytes of runtime code placed at an address.
///
/// The repo tests one refused entry (a DELEGATECALL, in test/BridgeDualVerifier.t.sol's constructor test). Nothing there tries CALLCODE,
/// SELFDESTRUCT, a 0xef first byte, or code where the watched byte is data.
contract AuditEntryScanTest is Test {
    uint256 next = 0xE000;

    function _at(bytes memory code) internal returns (IZirenProofVerifier e) {
        e = IZirenProofVerifier(address(uint160(++next)));
        vm.etch(address(e), code);
    }

    function _refused(bytes memory code, string memory what) internal {
        IZirenProofVerifier e = _at(code);
        try new ZirenBlockVerifier(e) returns (ZirenBlockVerifier) {
            fail(string.concat("accepted: ", what));
        } catch (bytes memory err) {
            assertEq(bytes32(bytes4(err)), bytes32(ZirenBlockVerifier.BadEntry.selector), what);
        }
    }

    function _accepted(bytes memory code, string memory what) internal {
        IZirenProofVerifier e = _at(code);
        ZirenBlockVerifier v = new ZirenBlockVerifier(e);
        assertEq(address(v.SHRINK()), address(e), what);
        assertEq(v.SHRINK_CODEHASH(), keccak256(code), what);
    }

    /// Every way one of the three instructions can run is refused.
    function test_scan_refusesEachWatchedInstructionWhereItCanRun() public {
        _refused(hex"ff", "SELFDESTRUCT first");
        _refused(hex"f4", "DELEGATECALL first");
        _refused(hex"f2", "CALLCODE first");
        _refused(hex"5bff", "JUMPDEST, SELFDESTRUCT");
        _refused(hex"6001f4", "PUSH1 1, DELEGATECALL");
        _refused(hex"6001f2", "PUSH1 1, CALLCODE");
        _refused(hex"60ffff", "PUSH1 0xff, then a SELFDESTRUCT that is an instruction");
        _refused(hex"005bff", "STOP, then a JUMPDEST a jump can land on, SELFDESTRUCT");
        _refused(hex"565bf4", "JUMP, JUMPDEST, DELEGATECALL");
        _refused(hex"f35bf2", "RETURN, JUMPDEST, CALLCODE");
        _refused(hex"fd5bff", "REVERT, JUMPDEST, SELFDESTRUCT");
        _refused(hex"fe5bff", "INVALID, JUMPDEST, SELFDESTRUCT");
        _refused(hex"6000600057ff", "JUMPI falls through to SELFDESTRUCT");
        _refused(hex"7f0000000000000000000000000000000000000000000000000000000000000000ff", "PUSH32 of zeros, SELFDESTRUCT");
        _refused(hex"00605b5bff", "STOP, PUSH1 0x5b (data), then a real JUMPDEST, SELFDESTRUCT");
    }

    /// The same bytes where they cannot run are not refused: PUSH data, and bytes after a halt with no JUMPDEST before them.
    function test_scan_acceptsTheSameBytesAsData() public {
        _accepted(hex"00", "STOP");
        _accepted(hex"60ff00", "PUSH1 0xff, STOP");
        _accepted(hex"61f4f200", "PUSH2 0xf4f2, STOP");
        _accepted(hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00", "PUSH32 of 0xff, STOP");
        _accepted(hex"00fff4f2", "STOP, then dead bytes");
        _accepted(hex"fefff4f2", "INVALID, then dead bytes");
        _accepted(hex"00605bff", "STOP, PUSH1 0x5b: that 0x5b is data, so no jump lands before the 0xff");
        _accepted(hex"6000fd60ff", "REVERT, then a PUSH1 whose data byte is the last byte");
        _accepted(hex"0060", "STOP, then a PUSH1 cut off by the end of the code");
    }

    /// No code, and a first byte 0xef (an EIP-7702 delegation: 0xef0100 and an address), are refused.
    function test_scan_refusesNoCodeAndADelegation() public {
        IZirenProofVerifier none = IZirenProofVerifier(address(0xE999));
        vm.expectRevert(ZirenBlockVerifier.BadEntry.selector);
        new ZirenBlockVerifier(none);
        // the address bytes are chosen so that the scan alone would pass them: only the first-byte rule refuses this
        _refused(hex"ef01001111111111111111111111111111111111111111", "a delegation");
        _refused(hex"ef", "0xef alone");
    }

    /// `verify` passes the entry SHA-256 of the public values, and answers false when the entry reverts or says no.
    function test_verify_asksTheEntryForTheDigestOfTheValues() public {
        DigestEntry entry = new DigestEntry();
        ZirenBlockVerifier v = new ZirenBlockVerifier(IZirenProofVerifier(address(entry)));
        bytes memory values = abi.encodePacked(keccak256("an id"));
        assertFalse(v.verify(values, "p"), "nothing settled");
        entry.settle(sha256(values));
        assertTrue(v.verify(values, "p"));
        assertTrue(v.verify(values, ""), "the packet is the entry's business");
        assertFalse(v.verify(abi.encodePacked(keccak256("another id")), "p"));
        entry.setReverting(true);
        assertFalse(v.verify(values, "p"), "a reverting entry is a refusal");
    }
}

/// A stand-in entry: true for a digest it was told is settled; can be made to revert.
contract DigestEntry is IZirenProofVerifier {
    mapping(bytes32 => bool) public settled;
    bool public reverting;

    function settle(bytes32 digest) external {
        settled[digest] = true;
    }

    function setReverting(bool r) external {
        reverting = r;
    }

    function verify(bytes calldata, bytes32 expectedOutputDigest) external view returns (bool) {
        require(!reverting, "no");
        return settled[expectedOutputDigest];
    }
}
