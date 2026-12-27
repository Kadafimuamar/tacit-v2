// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {TaxisSeatGate} from "../src/TaxisSeatGate.sol";
import {TaxisReserveZap} from "../src/TaxisReserveZap.sol";
import {StandInTac} from "./TaxisWeGate.t.sol";
import {TaxisSeatGateTest} from "./TaxisSeatGate.t.sol";

/// stands in for a router: gives `amount` of the token for whatever ETH it is sent, and sends back `back` wei
contract ZapRouter {
    function buy(StandInTac tac, address to, uint256 amount, uint256 back) external payable {
        tac.give(to, amount);
        if (back != 0) {
            (bool ok,) = msg.sender.call{value: back}("");
            require(ok, "refund");
        }
    }
}

/// a router that calls back into the zap before it gives the token, and keeps what the zap answered
contract ReenteringRouter {
    bytes public answer;
    bool public tried;

    function buy(StandInTac tac, TaxisReserveZap zap, address draw, uint256 amount) external payable {
        (bool ok, bytes memory r) =
            address(zap).call(abi.encodeCall(TaxisReserveZap.ask, (draw, address(tac), amount, hex"")));
        require(!ok, "the zap ran twice");
        tried = true;
        answer = r;
        tac.give(address(zap), amount);
    }
}

/// a token whose `approve` answers false
contract RefusingToken {
    function approve(address, uint256) external pure returns (bool) {
        return false;
    }

    function balanceOf(address) external pure returns (uint256) {
        return 0;
    }
}

interface VmDeal {
    function deal(address, uint256) external;
}

/// The seat gate with a reserve zap: the zap asks and reserves for its own caller, and nobody reserves another's lock.
contract TaxisSeatZapTest is TaxisSeatGateTest {
    TaxisReserveZap zap;
    ZapRouter router;

    function setUp() public virtual override {
        router = new ZapRouter();
        zap = new TaxisReserveZap(address(router));
        zapAt = address(zap);
        super.setUp();
        require(gate.ZAP() == address(zap), "the gate names the zap");
        VmDeal(address(vm)).deal(ALICE, 1 ether);
        VmDeal(address(vm)).deal(BOB, 1 ether);
    }

    function route(uint256 amount, uint256 back) internal view returns (bytes memory) {
        return abi.encodeCall(ZapRouter.buy, (tac, address(zap), amount, back));
    }

    function test_a_zap_needs_a_router_with_code() public {
        vm.expectRevert(TaxisReserveZap.NoRouter.selector);
        new TaxisReserveZap(address(0xdead));
    }

    function test_the_asker_reserves_through_the_zap_with_its_own_size_and_reference() public {
        four(1);
        bytes32 key = listed(S[1]);
        uint256 had = ALICE.balance;
        vm.prank(ALICE);
        zap.reserve{value: 0.01 ether}(address(gate), key, bytes32(uint256(7)), SMALL, address(tac), MIN_FEE, route(5 * MIN_FEE, 0.004 ether));
        (address to, uint64 sats, bytes32 ref) = gate.reservationOf(key);
        require(to == ALICE && sats == SMALL && ref == bytes32(uint256(7)), "for the caller, with its size and reference");
        require(tac.balanceOf(ALICE) == 4 * MIN_FEE, "the rest of what was bought, to the caller");
        require(ALICE.balance == had - 0.006 ether, "and the ETH the route gave back");
        require(tac.balanceOf(address(zap)) == 0 && address(zap).balance == 0, "nothing kept");
        require(tac.allowance(address(zap), address(gate)) == 0, "no approval left");
    }

    function test_nobody_reserves_another_accounts_lock_through_the_zap() public {
        four(1);
        bytes32 key = listed(S[1]);
        // the zap reserves for its caller, and the lock was asked for by ALICE
        vm.expectRevert(TaxisSeatGate.NotAsker.selector);
        vm.prank(BOB);
        zap.reserve{value: 0.01 ether}(address(gate), key, 0, SIZE, address(tac), MIN_FEE, route(MIN_FEE, 0));
        (address none,,) = gate.reservationOf(key);
        require(none == address(0) && BOB.balance == 1 ether, "nothing reserved, nothing spent");
    }

    function test_the_zap_asks_for_a_lock_for_its_caller() public {
        uint256 e = draw.epoch();
        uint256 had = tac.balanceOf(address(draw));
        vm.prank(BOB);
        zap.ask{value: 0.01 ether}(address(draw), address(tac), DEPOSIT, route(DEPOSIT + 3, 0));
        require(tac.balanceOf(address(draw)) == had + DEPOSIT && tac.balanceOf(BOB) == 3, "the deposit left, the rest back");
        address[] memory q = draw.queueOf(e);
        require(q[q.length - 1] == BOB, "asked for the caller");
        require(tac.balanceOf(address(zap)) == 0 && tac.allowance(address(zap), address(draw)) == 0, "nothing kept");
    }

    /// the router is called while a call runs: a call back into the zap is refused, and the outer call goes on
    function test_a_router_does_not_get_back_into_the_zap() public {
        ReenteringRouter back = new ReenteringRouter();
        TaxisReserveZap z = new TaxisReserveZap(address(back));
        uint256 e = draw.epoch();
        vm.prank(BOB);
        z.ask{value: 0.01 ether}(
            address(draw), address(tac), DEPOSIT, abi.encodeCall(ReenteringRouter.buy, (tac, z, address(draw), DEPOSIT))
        );
        require(back.tried(), "the router called back");
        require(bytes4(back.answer()) == TaxisReserveZap.Busy.selector, "refused as Busy");
        address[] memory q = draw.queueOf(e);
        require(q[q.length - 1] == BOB, "the outer call asked for its caller");
        // the lock is free again for the next call
        vm.prank(ALICE);
        zap.ask{value: 0.01 ether}(address(draw), address(tac), DEPOSIT, route(DEPOSIT, 0));
    }

    function test_a_route_that_fails_or_a_token_that_refuses_reverts() public {
        four(1);
        bytes32 key = listed(S[1]);
        vm.expectRevert(TaxisReserveZap.RouteFailed.selector);
        vm.prank(ALICE);
        zap.reserve{value: 0.01 ether}(address(gate), key, 0, SIZE, address(tac), MIN_FEE, hex"deadbeef");
        address no = address(new RefusingToken());
        vm.expectRevert(TaxisReserveZap.TokenFailed.selector);
        vm.prank(ALICE);
        zap.reserve{value: 0.01 ether}(address(gate), key, 0, SIZE, no, MIN_FEE, route(MIN_FEE, 0));
    }
}
