// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;
import {ERC20} from "oz/token/ERC20/ERC20.sol";
import {IERC1155} from "oz/token/ERC1155/IERC1155.sol";
import {IERC1155Receiver} from "oz/token/ERC1155/IERC1155Receiver.sol";
import {IERC165} from "oz/utils/introspection/IERC165.sol";
import {Strings} from "oz/utils/Strings.sol";

/// The ERC-20 wrapper of one class: a non-upgradeable minimal proxy (EIP-1167) of this contract,
/// cloned by the vault once per class. One base unit is one satoshi, and `decimals` is 8. The
/// vault's ERC-1155 units of the class that are sent here mint the same number of tokens to
/// the account that held them, and `unwrap` burns tokens for units again.
contract TaxisToken is ERC20, IERC1155Receiver {
    /// The vault that deployed the implementation and clones it: the only caller of `initialize`
    /// and of the receiver hook.
    address public immutable vault;
    /// The class this wrapper is for, set once by `initialize`. The implementation itself holds
    /// the maximum value, so `initialize` refuses it.
    uint256 public classId;
    /// A refused call: `initialize` by anyone but the vault, with a zero id or on an initialized
    /// wrapper; units that are not the vault's units of this class, are of zero amount or are a
    /// mint; a batch transfer; or an `unwrap` of zero.
    error InvalidReceipt();
    constructor() ERC20("", "") {
        vault = msg.sender;
        classId = type(uint256).max;
    }
    /// Sets the class of a clone, once. Only the vault may call, with a nonzero `id`.
    function initialize(uint256 id) external {
        if (msg.sender != vault || classId != 0 || id == 0)
            revert InvalidReceipt();
        classId = id;
    }
    /// "Taxis Bitcoin " and the class id as 32 bytes of hex.
    function name() public view override returns (string memory) {
        return
            string.concat("Taxis Bitcoin ", Strings.toHexString(classId, 32));
    }
    /// "txBTC-" and the top four bytes of the class id as hex.
    function symbol() public view override returns (string memory) {
        return string.concat("txBTC-", Strings.toHexString(classId >> 224, 4));
    }
    /// Eight, as for bitcoin: one base unit is one satoshi.
    function decimals() public pure override returns (uint8) {
        return 8;
    }
    /// ERC-165: `IERC165` and `IERC1155Receiver`.
    function supportsInterface(bytes4 i) external pure returns (bool) {
        return
            i == type(IERC165).interfaceId ||
            i == type(IERC1155Receiver).interfaceId;
    }
    /// Receiver hook for the vault's units: mints `amount` tokens to `from`, the account that
    /// held the units, never to the operator that sent them. Reverts `InvalidReceipt` unless the
    /// caller is the vault, `from` is not zero (a mint is refused), `id` is this class and
    /// `amount` is not zero.
    function onERC1155Received(
        address,
        address from,
        uint256 id,
        uint256 amount,
        bytes calldata
    ) external returns (bytes4) {
        if (
            msg.sender != vault ||
            from == address(0) ||
            id != classId ||
            amount == 0
        ) revert InvalidReceipt();
        _mint(from, amount);
        return IERC1155Receiver.onERC1155Received.selector;
    }
    /// Batch transfers are refused.
    function onERC1155BatchReceived(
        address,
        address,
        uint256[] calldata,
        uint256[] calldata,
        bytes calldata
    ) external pure returns (bytes4) {
        revert InvalidReceipt();
    }
    /// Burns `amount` of the caller's tokens, then sends the caller as many of the vault's units
    /// of the class from this wrapper's balance. Reverts `InvalidReceipt` for zero.
    function unwrap(uint256 amount) external {
        if (amount == 0) revert InvalidReceipt();
        _burn(msg.sender, amount);
        IERC1155(vault).safeTransferFrom(
            address(this),
            msg.sender,
            classId,
            amount,
            ""
        );
    }
}
