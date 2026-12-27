// SPDX-License-Identifier: MIT
pragma solidity ^0.8.29;
import {Fixture} from "./Fixture.sol";
import {TaxisGate, TaxisLock, TaxisVault} from "taxis-vault/TaxisGate.sol";
import {TaxisToken} from "taxis-vault/TaxisToken.sol";
interface Vm {
    function prank(address) external;
    function expectRevert() external;
    function expectRevert(bytes4) external;
    function warp(uint256) external;
    function chainId(uint256) external;
}
contract Receiver {
    bool public nested;
    function enter(TaxisLock nft, TaxisVault v, uint id) external {
        nft.approve(address(v), id);
        v.deposit(id);
    }
    function onERC721Received(
        address,
        address,
        uint,
        bytes calldata
    ) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }
    function onERC1155Received(
        address,
        address,
        uint id,
        uint value,
        bytes calldata
    ) external returns (bytes4) {
        TaxisVault v = TaxisVault(msg.sender);
        require(
            v.totalSupply(id) == v.lockedSats(id) &&
                value == v.balanceOf(address(this), id)
        );
        (nested, ) = msg.sender.call(
            abi.encodeCall(v.withdraw, (v.lock().idOf(bytes32(uint(11)), 0)))
        );
        return this.onERC1155Received.selector;
    }
}
contract TaxisTest {
    Vm constant vm = Vm(address(uint160(uint(keccak256("hevm cheat code")))));
    address constant A = address(0xa11ce);
    address constant B = address(0xb0b);
    Fixture f;
    TaxisLock l;
    TaxisVault v;
    uint c;
    uint d;
    uint x;
    uint y;
    function setUp() public {
        f = new Fixture(bytes32(uint(99)));
        l = f.lock();
        v = f.vault();
        c = f.classOf(bytes32(uint(1)));
        d = f.classOf(bytes32(uint(2)));
        x = f.issue(A, rec(1, 100, c));
        y = f.issue(A, rec(2, 60, c));
    }
    function rec(
        uint n,
        uint64 value,
        uint cls
    ) internal pure returns (TaxisLock.Record memory) {
        return
            TaxisLock.Record(
                bytes32(n),
                0,
                value,
                0,
                bytes32(n + 100),
                bytes32(n + 200),
                bytes32(n + 300),
                cls
            );
    }
    function deposit(uint id) internal {
        vm.prank(A);
        l.approve(address(v), id);
        vm.prank(A);
        v.deposit(id);
    }
    function check(uint cls, uint face) internal view {
        require(v.totalSupply(cls) == face && v.lockedSats(cls) == face);
        address w = v.wrapper(cls);
        if (w != address(0))
            require(TaxisToken(w).totalSupply() == v.balanceOf(w, cls));
    }
    function testWrapperExistsBeforeFirstTransfer() public {
        require(v.wrapper(c) == address(0));
        deposit(x);
        address w = v.wrapper(c);
        require(w.code.length > 0);
        vm.prank(A);
        v.safeTransferFrom(A, w, c, 100, "");
        check(c, 100);
        require(TaxisToken(w).balanceOf(A) == 100);
    }
    function testClosedGate() public {
        TaxisGate real = new TaxisGate(bytes32(uint(99)));
        TaxisLock official = real.lock();
        vm.expectRevert(TaxisLock.GateOnly.selector);
        official.issue(A, rec(3, 1, c));
        vm.expectRevert(TaxisLock.GateOnly.selector);
        l.consume(x);
        vm.expectRevert(TaxisLock.GateOnly.selector);
        l.bindVault(B);
        vm.chainId(1);
        vm.expectRevert();
        f.issue(A, rec(3, 1, c));
    }
    function testReplayAndProfile() public {
        TaxisLock.Record memory r = rec(1, 100, d);
        r.seed = bytes32(uint(10));
        vm.expectRevert(TaxisLock.InvalidLock.selector);
        f.issue(B, r);
        r = rec(3, 100, d);
        r.seed = bytes32(uint(101));
        vm.expectRevert(TaxisLock.InvalidLock.selector);
        f.issue(A, r);
        vm.expectRevert();
        f.issue(A, rec(3, 100, 1234));
        vm.expectRevert();
        f.issue(A, rec(3, 0, c));
    }
    function testOnlyMature() public {
        TaxisLock.Record memory r = rec(3, 2, c);
        r.matureAt = uint64(block.timestamp + 3 days);
        uint id = f.issue(A, r);
        vm.prank(A);
        l.approve(address(v), id);
        vm.expectRevert();
        vm.prank(A);
        v.deposit(id);
        vm.expectRevert(TaxisGate.InvalidOpening.selector);
        vm.prank(A);
        f.redeem(id, 0, 0, 0, 0);
        vm.warp(r.matureAt);
        vm.prank(A);
        v.deposit(id);
        check(c, 2);
    }
    function testNoUnsolicitedOrApprovedBurn() public {
        vm.expectRevert(TaxisLock.EscrowOnly.selector);
        vm.prank(A);
        l.transferFrom(A, address(v), x);
        vm.prank(A);
        l.approve(B, x);
        vm.expectRevert(TaxisGate.NotOwner.selector);
        vm.prank(B);
        f.redeem(x, 0, 0, 0, 0);
        vm.expectRevert();
        vm.prank(B);
        v.deposit(x);
        vm.prank(B);
        l.transferFrom(A, B, x);
        require(l.getApproved(x) == address(0) && l.epoch(x) == 2);
        vm.expectRevert(TaxisGate.NotOwner.selector);
        vm.prank(A);
        f.redeem(x, 0, 0, 0, 0);
    }
    function testLockedAndUnderfunded() public {
        deposit(x);
        vm.expectRevert(TaxisGate.NotOwner.selector);
        vm.prank(address(v));
        f.redeem(x, 0, 0, 0, 0);
        vm.prank(A);
        v.safeTransferFrom(A, B, c, 99, "");
        vm.expectRevert();
        vm.prank(B);
        v.withdraw(x);
        check(c, 100);
        require(l.ownerOf(x) == address(v));
        vm.prank(A);
        v.safeTransferFrom(A, B, c, 1, "");
        vm.prank(B);
        v.withdraw(x);
        require(l.ownerOf(x) == B && f.redeemKeyOf(bytes32(uint(101))) == 0);
        check(c, 0);
        vm.expectRevert();
        vm.prank(A);
        v.withdraw(x);
    }
    function testClassIsolation() public {
        uint z = f.issue(A, rec(3, 100, d));
        deposit(z);
        deposit(x);
        address w = v.createWrapper(c);
        address u = v.createWrapper(d);
        require(u != w && v.createWrapper(c) == w);
        vm.expectRevert();
        vm.prank(A);
        v.safeTransferFrom(A, w, d, 100, "");
        vm.prank(A);
        v.safeTransferFrom(A, B, d, 100, "");
        vm.expectRevert();
        vm.prank(B);
        v.withdraw(x);
        vm.expectRevert();
        TaxisToken(w).initialize(d);
        vm.expectRevert();
        TaxisToken(w).onERC1155Received(B, B, c, 100, "");
        vm.expectRevert();
        TaxisToken(w).onERC1155BatchReceived(
            B,
            B,
            new uint[](0),
            new uint[](0),
            ""
        );
        check(c, 100);
        check(d, 100);
    }
    function testCallbackAccounting() public {
        Receiver r = new Receiver();
        uint id = f.issue(address(r), rec(11, 12, c));
        r.enter(l, v, id);
        require(!r.nested() && l.ownerOf(id) == address(v));
        check(c, 12);
    }
    function testFuzzPoolAndTrade(uint64 raw) public {
        deposit(x);
        deposit(y);
        check(c, 160);
        uint cut = 1 + (raw % 99);
        TaxisToken w = TaxisToken(v.createWrapper(c));
        require(w.decimals() == 8 && address(w).code.length == 45);
        vm.prank(A);
        v.setApprovalForAll(B, true);
        vm.prank(B);
        v.safeTransferFrom(A, address(w), c, cut, "");
        require(w.balanceOf(A) == cut);
        vm.prank(A);
        w.transfer(B, cut);
        check(c, 160);
        vm.prank(B);
        w.unwrap(cut);
        vm.prank(A);
        v.safeTransferFrom(A, B, c, 100 - cut, "");
        vm.prank(B);
        v.withdraw(x);
        check(c, 60);
        vm.prank(A);
        v.withdraw(y);
        check(c, 0);
        require(l.ownerOf(x) == B && l.ownerOf(y) == A);
    }
    function testInventoryFragmentation() public {
        deposit(x);
        deposit(y);
        vm.prank(A);
        v.safeTransferFrom(A, B, c, 80, "");
        vm.prank(B);
        v.withdraw(y);
        check(c, 100);
        // 20 + 80 are fully backed but neither user can take a 100-sat indivisible NFT.
        vm.expectRevert();
        vm.prank(A);
        v.withdraw(x);
        vm.expectRevert();
        vm.prank(B);
        v.withdraw(x);
    }
}
