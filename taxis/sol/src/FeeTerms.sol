// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// the token reservations are paid in: a plain ERC-20
interface IFeeToken {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// what a reservation costs, as deployed (see `TaxisWeGate.fee`): the constructor stores every field as an immutable, so
/// nothing, and nobody, changes the token or the terms afterwards
struct FeeTerms {
    address token; // TAC
    uint96 minFee; // the fee when nobody has reserved for a while
    uint32 doubling; // seconds of heat that double the fee; with no reservations the fee halves in this long
    uint32 step; // seconds of heat one reservation adds
}
