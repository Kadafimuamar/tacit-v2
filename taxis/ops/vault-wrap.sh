#!/usr/bin/env bash
# A holder of units: wrap them into the class's ERC-20 (send them to the wrapper, which mints as many).
#   vault-wrap.sh <units>
# Prints the ERC-20's address, name and the balance held (8 decimals: one unit is one satoshi).
. "$(dirname "$0")/lib.sh"
n=${1:?how many units (satoshis)}
class=$(word "$GATE" "CLASS()(uint256)"); who=$(me)
erc20=$(word "$VAULT" "wrapper(uint256)(address)" "$class")
[ "$erc20" != 0x0000000000000000000000000000000000000000 ] || die "the class has no wrapper yet: it is made at the first vault deposit"
send "$VAULT" "safeTransferFrom(address,address,uint256,uint256,bytes)" "$who" "$erc20" "$class" "$n" 0x
echo "erc20 $erc20 $(call "$erc20" "symbol()(string)") decimals $(word "$erc20" "decimals()(uint8)")"
echo "erc20 balance $(word "$erc20" "balanceOf(address)(uint256)" "$who"), units left $(word "$VAULT" "balanceOf(address,uint256)(uint256)" "$who" "$class")"
