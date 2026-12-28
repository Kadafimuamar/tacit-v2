// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @title RehearsalTac
/// @notice NOT TAC. A plain 18-decimal ERC-20 with no value, made for a rehearsal of txBTC on a test network: it stands in
/// for TAC as the seats contract's stake and as the fee and deposit token of the seat gate and its draw. The whole supply
/// is minted to the deployer, who hands it to the test accounts. No owner, no mint after deploy, no hooks.
contract RehearsalTac {
    string public constant name = "Rehearsal TAC (test network, no value)";
    string public constant symbol = "rTAC";
    uint8 public constant decimals = 18;
    uint256 public immutable totalSupply;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 amount);
    event Approval(address indexed owner, address indexed spender, uint256 amount);

    constructor(uint256 supply) {
        totalSupply = supply;
        balanceOf[msg.sender] = supply;
        emit Transfer(address(0), msg.sender, supply);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _move(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) allowance[from][msg.sender] = allowed - amount;
        _move(from, to, amount);
        return true;
    }

    function _move(address from, address to, uint256 amount) private {
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}
