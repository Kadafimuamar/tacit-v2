// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {BridgeSP1Verifier} from "../../src/BridgeSP1Verifier.sol";
import {BridgeSP1VerifierToy} from "./src/BridgeSP1VerifierToy.sol";

/// Reaches the same pairing check and vk constants as `verifyProof`, with the nonce supplied.
contract BridgeSP1VerifierHarness is BridgeSP1Verifier {
    function verifyWithNonce(bytes32 programVKey, bytes calldata publicValues, uint256 nonce, bytes calldata proofBytes)
        external
        view
    {
        _verify(programVKey, publicValues, nonce, proofBytes);
    }
}

/// The four Taxis mainnet proofs (test lane, Ethereum canary, payment-gated lock, tripwire), made under the sealed
/// tacit-bls-phase2-wrap key (vk sha256 bee87987...d850). Public values are the raw statements S; their masked
/// sha256 is public input 2. Taxis proofs carry a derived nonce, so they go through the harness; `verifyProof` itself
/// keeps nonce 0 for BridgeGate's standard SP1 proofs.
contract BridgeSP1VerifierProofsTest is Test {
    bytes32 constant TESTLANE_KEY = bytes32(uint256(446245933101775180292932588483969960739513620370445622867140104415876825063));
    uint256 constant TESTLANE_NONCE = 12528470785742307996220131803415382954;
    bytes constant TESTLANE_PV = hex"74616369742d7072617869732d64656d6f2d62616c616e63652d76310100000000000000000000000000001a8f86d612db457d7c0252a282000000000000000000000000000000000000000000000002b5e3af16b18800002089c5a1b7aabe581be53fd604108715f441a0535547aa93c301b804d33aa69713a49a83f866d8cedefa9a23f6c6103691a4c39befbc9ca7bb738a7055105195";
    bytes constant TESTLANE_PROOF = hex"000000000000000000000000000000001692c1aa87b0c53ed32c972d0d623ff8ecf00d2031dcda8154ba5f5adbbb1d2143b1b4257df6869ffcf19c744164a1c6000000000000000000000000000000001795a9daa31dba9a5b30cdbdc7a04beeaed3503c1f9ee03c793bb690fb10d46e63898558777c5d18268c73a410a2709900000000000000000000000000000000149ada7a4d53da5ea07b1bbfd781d2c6ee17a2891e98320ede7a2dcee0bb156abb140810f9486b1376f73039ac6d0a9a000000000000000000000000000000000e159a98304deedd6a0b193a9f33dea21f6f0add79b276ce77f23a5ce9c88d3cd89d34d92af90e4abaed558a5e9ee94700000000000000000000000000000000040bfd348421af771c6680e351ec2e0a8dcdca034443171f86fcd81ee1b61572002eaf65d6ee59d18fe9e78b902cecce00000000000000000000000000000000047e76910c6da785c75714d56ca2a695c1c2564f44fa4490e19710602d90dd5172d8608410ab89c7818e86331dd6886f000000000000000000000000000000000b518fe5c0b680f366a5c0ffa98df6bd78a28ce18542e2f243560258b9f2eec244068eaeb35a518f5aa7d3342aa56ad9000000000000000000000000000000000bb8e20facb1d0ed855ea8e72df4a1807fdc62165c5997b3daa151b773797a90aafcbd3408de5176b3f2c0bd4cdc42f7";
    bytes32 constant CANARY_KEY = bytes32(uint256(446245933101775180292932588483969960739513620370445622867140104415876825063));
    uint256 constant CANARY_NONCE = 1132784245321312779052088482216360766;
    bytes constant CANARY_PV = hex"74616369742d7072617869732d64656d6f2d62616c616e63652d7631010000000000000057b2632a0b312f584a4a00d7d404ef375afce8b200000000000000000000000000000000000000000000000000038d7ea4c680007593f83ead59ba453d9536081566c4d79587aee13afc79aff25bc2ef22721b838e01b3ec6d3b3ae18d6bf2c844f04704b8aa91f406d6015f660734db2f76241e";
    bytes constant CANARY_PROOF = hex"0000000000000000000000000000000011baeefca08eb76b7c5b2c406964034ff8f80fd869f2f56d877efd2568c51f599f358d5387ebd332e536cb40413c1c99000000000000000000000000000000001995f23b35f637f70fd211fbe8a82a19763b6b887d4c39264bfda309d3b4dcbbb7f08e4e734e8679acb5d0930511fc0e000000000000000000000000000000000a16131c53ce7c379b3f57a7c81be87ce6da49f36732deb69309e7e5205f2de66eb44629a2202fbb72426af8ba5053010000000000000000000000000000000015bfc56ea8f4997cd654588ad61ecf5f7f8956f419a44d7e70d0114fba6463d7f1efe6f241d5ac24790a0266f355f2f30000000000000000000000000000000009856fffc607c8bf20a7c267c8ad28bc7ceb6b0eb50cb1076894dcf4aced64badca370e35e782658f9e2773e6ea2c2c60000000000000000000000000000000013ed7ef80787e2baadd0127064eb493000f1c4c54b581f4b2d57576790bb3883d46b3d60ffa64f563fc8056b034c88fb0000000000000000000000000000000009552c05fef7d37cfc0e74db3505e436fd1ae84d222d3abc471df549a929d107d0f8696c919842b217fde7a7ea79690d000000000000000000000000000000000cf3fa5ebeb7141613b7c4e302f1d238400229f89fe24fcbe04db74a72fbf503b726e0d66028db46a16031997e2ab3ed";
    bytes32 constant VENDING_KEY = bytes32(uint256(376756629698489034769863345684191792083599428048440452408217969459070923690));
    uint256 constant VENDING_NONCE = 14454223255903027434600172562234097915;
    bytes constant VENDING_PV = hex"74616369742d7072617869732d64656d6f2d76656e642d763142f70e00edb1e52af4e48af26f01487743b7cc96037f9ba503f60000000000000000000009170217580200000000000016001476bff32c62f85e4a7177c7a8a2fe13853236525302001c4bd7016f5234cc2162f3810bf84610ea684b6a8d07c0e5fe936d1ae38d03a0";
    bytes constant VENDING_PROOF = hex"0000000000000000000000000000000014d913b0e46786bb3c9419b87976d28557c570d3025872ddbcb7182ac27179ab79fd6f4b7f43ca338f2b72452755c22b0000000000000000000000000000000008886ed82803f152f57249dab22e10057f067ca0371d3b69b02b8d3d7577ecb08b74981082d988622d16e988ccfe95fa00000000000000000000000000000000029ba5c7d0bcf264a8e0fabd5a2775f4dd83902c7593d8ee975b130348fea520013277a731de3b9537f67939ebd6b1b6000000000000000000000000000000000adcf0cb382dbf268899724f2e3d026e430ad9219db09cad43ee7c0aeed177afeab209092790cd8488d5115b992b48d50000000000000000000000000000000005b1ed83a0bc294c14397d44d3eba290228b6d376389a0e5faf3360c50b349e156d02a3686dbeedec2bf46bbb709d3ed000000000000000000000000000000000e6b6cff8f45be4483b7a1626a7b08147d36ee13674210ce67ab4311f6cb36107276c56ec6f450c7da623a4c6435ce26000000000000000000000000000000000eb5884158d1a47acb9da587b92c7e2f26fa0686842de54e24cec6864621baacb667a6713f9ba4328d3442abd1aa7058000000000000000000000000000000001807807a1af6ec679f280d37cfa233e17d32385fa5b3e38424db3afb2c9d2d97824e4a15864096c5a2bdef2668dcdcd5";
    bytes32 constant TRIPWIRE_KEY = bytes32(uint256(377640424855420956182561555698439997765067807962863306684500399318413320850));
    uint256 constant TRIPWIRE_NONCE = 20487672097266106783685842685069354382;
    bytes constant TRIPWIRE_PV = hex"74616369742d7072617869732d64656d6f2d747269702d76314ff70e00317bb286b57f708f74a851a8482a5f2a89ea506048ed0100000000000000000009170217fa25eb775c710854dd1e97b1b95c8c7993596f5c92282177556fa205e5b00358020000000200aedecd32df20a6a36e418a5cd98e7833455f0f6add02aa891dd09ee993573187fb2bfd7c35c75e4382384b1b28b442c506aee70c20a4b533055f02ab9b3f2989";
    bytes constant TRIPWIRE_PROOF = hex"000000000000000000000000000000001841d1bead67aa10566c5cceeca4b3a10e97c056245072c0e13ebdeb736075a41bb28c1bf1408f4dbca097a57da22365000000000000000000000000000000000ecad819810058bf8a16683d9acd4a473d42d3a2421ae07e186ecac73d4c2ec6661d38c53501be2c252eb4f1b9f9b143000000000000000000000000000000000d294ff8ac2f00b91b9787001ea1dc3477e6347dcb066fd6ec7f1d1c94a892a588613c50c2ea05e4f28f0024dfb82cdb0000000000000000000000000000000019fba3c15d4e9f6e8913e87c2f2677ec9e2a5761580a52d036331339bffcfaedad5188980c81207e9395489fa2d7afa60000000000000000000000000000000011f23fde7bedcc2f9d3ac94f674cf39603238968da60d9e6b2559c43eb13893d09a2886e29e8d4177003f4a9de54df5c000000000000000000000000000000000a4ded5937d21a25f8c41db8fde9bbd7cb4e9349363e2f491a8cb103b648e96531299b859f1c25d671207f1d409dbb04000000000000000000000000000000000b254154e36efb6a6360c2c832eeae7ae7d3ef9d1fd969ee120838571ec5224ce39a229baa83b48ec02a8cb0892b25de000000000000000000000000000000000bdd2248850e5b65a8a0aac440e6b25280c00980b150b006a3d635d939034e3728bd461f64a70dfc74044d06cc87da9d";

    BridgeSP1VerifierHarness h;
    BridgeSP1VerifierToy toy;

    function setUp() public {
        h = new BridgeSP1VerifierHarness();
        toy = new BridgeSP1VerifierToy();
    }

    function testTestLaneRealProofAccepted() public view {
        h.verifyWithNonce(TESTLANE_KEY, TESTLANE_PV, TESTLANE_NONCE, TESTLANE_PROOF);
    }

    function testTestLaneRejectsOtherProgramKey() public {
        vm.expectRevert();
        h.verifyWithNonce(bytes32(uint256(TESTLANE_KEY) ^ 1), TESTLANE_PV, TESTLANE_NONCE, TESTLANE_PROOF);
    }

    function testTestLaneRejectsOtherStatement() public {
        bytes memory pv = TESTLANE_PV;
        pv[pv.length - 1] ^= 0x01;
        vm.expectRevert();
        h.verifyWithNonce(TESTLANE_KEY, pv, TESTLANE_NONCE, TESTLANE_PROOF);
    }

    function testTestLaneRejectsOtherNonce() public {
        vm.expectRevert();
        h.verifyWithNonce(TESTLANE_KEY, TESTLANE_PV, TESTLANE_NONCE + 1, TESTLANE_PROOF);
    }

    function testTestLaneRejectsChangedProofCoordinate() public {
        bytes memory p = TESTLANE_PROOF;
        p[511] ^= 0x01; // last byte of C.y
        vm.expectRevert();
        h.verifyWithNonce(TESTLANE_KEY, TESTLANE_PV, TESTLANE_NONCE, p);
    }

    function testTestLaneProductionEntryRejectsItAtNonceZero() public {
        vm.expectRevert();
        h.verifyProof(TESTLANE_KEY, TESTLANE_PV, TESTLANE_PROOF);
    }

    function testTestLaneToyKeyRejectsIt() public {
        vm.expectRevert();
        toy.verifyProof(TESTLANE_KEY, TESTLANE_PV, TESTLANE_PROOF);
    }

    function testCanaryRealProofAccepted() public view {
        h.verifyWithNonce(CANARY_KEY, CANARY_PV, CANARY_NONCE, CANARY_PROOF);
    }

    function testCanaryRejectsOtherProgramKey() public {
        vm.expectRevert();
        h.verifyWithNonce(bytes32(uint256(CANARY_KEY) ^ 1), CANARY_PV, CANARY_NONCE, CANARY_PROOF);
    }

    function testCanaryRejectsOtherStatement() public {
        bytes memory pv = CANARY_PV;
        pv[pv.length - 1] ^= 0x01;
        vm.expectRevert();
        h.verifyWithNonce(CANARY_KEY, pv, CANARY_NONCE, CANARY_PROOF);
    }

    function testCanaryRejectsOtherNonce() public {
        vm.expectRevert();
        h.verifyWithNonce(CANARY_KEY, CANARY_PV, CANARY_NONCE + 1, CANARY_PROOF);
    }

    function testCanaryRejectsChangedProofCoordinate() public {
        bytes memory p = CANARY_PROOF;
        p[511] ^= 0x01; // last byte of C.y
        vm.expectRevert();
        h.verifyWithNonce(CANARY_KEY, CANARY_PV, CANARY_NONCE, p);
    }

    function testCanaryProductionEntryRejectsItAtNonceZero() public {
        vm.expectRevert();
        h.verifyProof(CANARY_KEY, CANARY_PV, CANARY_PROOF);
    }

    function testCanaryToyKeyRejectsIt() public {
        vm.expectRevert();
        toy.verifyProof(CANARY_KEY, CANARY_PV, CANARY_PROOF);
    }

    function testVendingRealProofAccepted() public view {
        h.verifyWithNonce(VENDING_KEY, VENDING_PV, VENDING_NONCE, VENDING_PROOF);
    }

    function testVendingRejectsOtherProgramKey() public {
        vm.expectRevert();
        h.verifyWithNonce(bytes32(uint256(VENDING_KEY) ^ 1), VENDING_PV, VENDING_NONCE, VENDING_PROOF);
    }

    function testVendingRejectsOtherStatement() public {
        bytes memory pv = VENDING_PV;
        pv[pv.length - 1] ^= 0x01;
        vm.expectRevert();
        h.verifyWithNonce(VENDING_KEY, pv, VENDING_NONCE, VENDING_PROOF);
    }

    function testVendingRejectsOtherNonce() public {
        vm.expectRevert();
        h.verifyWithNonce(VENDING_KEY, VENDING_PV, VENDING_NONCE + 1, VENDING_PROOF);
    }

    function testVendingRejectsChangedProofCoordinate() public {
        bytes memory p = VENDING_PROOF;
        p[511] ^= 0x01; // last byte of C.y
        vm.expectRevert();
        h.verifyWithNonce(VENDING_KEY, VENDING_PV, VENDING_NONCE, p);
    }

    function testVendingProductionEntryRejectsItAtNonceZero() public {
        vm.expectRevert();
        h.verifyProof(VENDING_KEY, VENDING_PV, VENDING_PROOF);
    }

    function testVendingToyKeyRejectsIt() public {
        vm.expectRevert();
        toy.verifyProof(VENDING_KEY, VENDING_PV, VENDING_PROOF);
    }

    function testTripwireRealProofAccepted() public view {
        h.verifyWithNonce(TRIPWIRE_KEY, TRIPWIRE_PV, TRIPWIRE_NONCE, TRIPWIRE_PROOF);
    }

    function testTripwireRejectsOtherProgramKey() public {
        vm.expectRevert();
        h.verifyWithNonce(bytes32(uint256(TRIPWIRE_KEY) ^ 1), TRIPWIRE_PV, TRIPWIRE_NONCE, TRIPWIRE_PROOF);
    }

    function testTripwireRejectsOtherStatement() public {
        bytes memory pv = TRIPWIRE_PV;
        pv[pv.length - 1] ^= 0x01;
        vm.expectRevert();
        h.verifyWithNonce(TRIPWIRE_KEY, pv, TRIPWIRE_NONCE, TRIPWIRE_PROOF);
    }

    function testTripwireRejectsOtherNonce() public {
        vm.expectRevert();
        h.verifyWithNonce(TRIPWIRE_KEY, TRIPWIRE_PV, TRIPWIRE_NONCE + 1, TRIPWIRE_PROOF);
    }

    function testTripwireRejectsChangedProofCoordinate() public {
        bytes memory p = TRIPWIRE_PROOF;
        p[511] ^= 0x01; // last byte of C.y
        vm.expectRevert();
        h.verifyWithNonce(TRIPWIRE_KEY, TRIPWIRE_PV, TRIPWIRE_NONCE, p);
    }

    function testTripwireProductionEntryRejectsItAtNonceZero() public {
        vm.expectRevert();
        h.verifyProof(TRIPWIRE_KEY, TRIPWIRE_PV, TRIPWIRE_PROOF);
    }

    function testTripwireToyKeyRejectsIt() public {
        vm.expectRevert();
        toy.verifyProof(TRIPWIRE_KEY, TRIPWIRE_PV, TRIPWIRE_PROOF);
    }
}
