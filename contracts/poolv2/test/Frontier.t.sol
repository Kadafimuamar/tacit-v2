// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;
import {Test} from "forge-std/Test.sol";
import {HasherStack} from "./HasherStack.sol";
import {BenchBLS} from "./BenchBLS.sol";
import {ShieldedPoolV2,IPoolV2Hasher,IPoolV2Verifier} from "../src/ShieldedPoolV2.sol";

contract FrontierTest is Test {
    ShieldedPoolV2 grouped;
    ShieldedPoolV2 single;
    function setUp() public {
        IPoolV2Hasher h = IPoolV2Hasher(address(HasherStack.make()));
        IPoolV2Verifier v = IPoolV2Verifier(address(new BenchBLS()));
        ShieldedPoolV2.AssetConfig[] memory a = new ShieldedPoolV2.AssetConfig[](1);
        a[0] = ShieldedPoolV2.AssetConfig(1,address(0),1);
        grouped = new ShieldedPoolV2(v,h,a);
        single = new ShieldedPoolV2(v,h,a);
        vm.deal(address(this),1 ether);
    }
    function testFuzz_frontier(uint8 prefix,uint8 size,uint128 salt) public {
        assertLt(address(grouped).code.length, 10700);
        uint256 n = bound(size,1,8);
        uint256 offset = bound(prefix,0,16);
        for(uint256 i; i<offset; ++i) {
            grouped.shield{value:1}(1,1,i,"");
            single.shield{value:1}(1,1,i,"");
        }
        uint64[] memory units = new uint64[](n);
        uint256[] memory inners = new uint256[](n);
        bytes[] memory memos = new bytes[](n);
        uint256 interim;
        for(uint256 i; i<n; ++i){
            units[i]=2;
            inners[i]=uint256(salt)+i;
            memos[i]=new bytes(1152);
            single.shield{value:2}(1,2,inners[i],memos[i]);
            if(i==0) interim=single.root();
        }
        uint256 old=grouped.root();
        vm.expectRevert();
        grouped.shieldMany{value:2*n-1}(1,units,inners,memos);
        assertEq(grouped.root(),old);
        assertEq(grouped.nextIndex(),2*offset);
        grouped.shieldMany{value:2*n}(1,units,inners,memos);
        assertEq(grouped.root(),single.root());
        assertTrue(grouped.knownRoot(old));
        if(n>1) assertFalse(grouped.knownRoot(interim));
        grouped.shield{value:1}(1,1,42,"");
        single.shield{value:1}(1,1,42,"");
        assertEq(grouped.root(),single.root());
        assertEq(grouped.held(1),single.held(1));
    }
}
