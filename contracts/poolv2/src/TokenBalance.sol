// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";

/// The balance call failed or returned less than 32 bytes.
error BalanceReadFailed();

/// `token.balanceOf(account)`; reverts unless the call succeeds and returns at least a word, so a balance that could not be
/// read is never taken for zero (Solady's `balanceOf` helper returns zero there). Balance differences are measured with
/// this.
function tokenBalance(address token, address account) view returns (uint256) {
    (bool ok, uint256 amount) = SafeTransferLib.checkBalanceOf(token, account);
    if (!ok) revert BalanceReadFailed();
    return amount;
}
