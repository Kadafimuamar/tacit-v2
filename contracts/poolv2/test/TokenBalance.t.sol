// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {ShieldedPoolV2, IPoolV2Verifier, IPoolV2Hasher} from "../src/ShieldedPoolV2.sol";
import {ShieldBoxes} from "../src/ShieldBox.sol";
import {BalanceReadFailed} from "../src/TokenBalance.sol";
import {HasherStack} from "./HasherStack.sol";
import {FlagVerifier} from "./PoolV2Mocks.sol";

/// A token whose balanceOf can be made to revert or to return nothing, and whose transferFrom moves nothing and makes
/// balanceOf readable again.
contract UnreadableToken {
    mapping(address => uint256) internal bal;
    uint8 public mode; // 0 readable, 1 reverts, 2 returns no data

    function decimals() external pure returns (uint8) {
        return 8;
    }

    function mint(address to, uint256 a) external {
        bal[to] += a;
    }

    function set(uint8 m) external {
        mode = m;
    }

    function balanceOf(address a) external view returns (uint256) {
        if (mode == 1) revert();
        if (mode == 2) {
            assembly {
                return(0, 0)
            }
        }
        return bal[a];
    }

    function approve(address, uint256) external pure returns (bool) {
        return true;
    }

    function transfer(address to, uint256 a) external returns (bool) {
        bal[msg.sender] -= a;
        bal[to] += a;
        return true;
    }

    function transferFrom(address, address, uint256) external returns (bool) {
        mode = 0;
        return true;
    }
}

/// A balance that cannot be read is an error, never zero.
contract TokenBalanceTest is Test {
    ShieldedPoolV2 pool;
    UnreadableToken t;
    uint256 id;

    function setUp() public {
        ShieldedPoolV2.AssetConfig[] memory a = new ShieldedPoolV2.AssetConfig[](1);
        a[0] = ShieldedPoolV2.AssetConfig(1, address(0), 1e10);
        pool = new ShieldedPoolV2(IPoolV2Verifier(address(new FlagVerifier())), IPoolV2Hasher(address(HasherStack.make())), a);
        t = new UnreadableToken();
        id = pool.register(address(t));
        t.mint(address(pool), 500);
    }

    function test_shieldRevertsWhenTheFirstReadReverts() public {
        t.set(1);
        vm.expectRevert(BalanceReadFailed.selector);
        pool.shield(id, 500, 7, "");
        assertEq(pool.held(id), 0);
    }

    function test_shieldRevertsWhenTheFirstReadReturnsNothing() public {
        t.set(2);
        vm.expectRevert(BalanceReadFailed.selector);
        pool.shield(id, 500, 7, "");
        assertEq(pool.held(id), 0);
    }

    function test_shieldCreditsNothingWhenNothingArrives() public {
        vm.expectRevert(ShieldedPoolV2.ShortArrival.selector);
        pool.shield(id, 500, 7, "");
    }

    function test_boxReadsRevertWhenUnreadable() public {
        ShieldBoxes boxes = new ShieldBoxes(pool);
        ShieldBoxes.Intent memory i = ShieldBoxes.Intent(id, 7, keccak256(""), address(this), 0, 0);
        t.set(1);
        vm.expectRevert(BalanceReadFailed.selector);
        boxes.complete(i, "");
        vm.expectRevert(BalanceReadFailed.selector);
        boxes.refund(i, address(t));
    }
}
