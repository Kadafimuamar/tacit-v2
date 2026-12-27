// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;
import {TaxisToken} from "taxis-vault/TaxisToken.sol";

/// Single seller and fixed synthetic price for the two test purchases.
contract FixedSale {
    TaxisToken public immutable token;
    address payable public immutable seller;
    uint256 public sold;
    uint256 public paid;
    event Fill(address indexed buyer, uint256 units, uint256 weiPaid);

    constructor(TaxisToken t) {
        seller = payable(msg.sender);
        token = t;
    }

    function buy(uint256 units) external payable {
        require(units != 0 && msg.value == units * 1 gwei);
        sold += units;
        paid += msg.value;
        require(token.transferFrom(seller, msg.sender, units));
        (bool ok,) = seller.call{value: msg.value}("");
        require(ok);
        emit Fill(msg.sender, units, msg.value);
    }
}
