#!/usr/bin/env bash
# A holder of the ERC-20: turn it back into units of the class (`TaxisToken.unwrap`).
#   vault-unwrap.sh <amount>
. "$(dirname "$0")/lib.sh"
n=${1:?how much of the ERC-20 (satoshis)}
class=$(word "$GATE" "CLASS()(uint256)"); who=$(me)
erc20=$(word "$VAULT" "wrapper(uint256)(address)" "$class")
send "$erc20" "unwrap(uint256)" "$n"
echo "erc20 balance $(word "$erc20" "balanceOf(address)(uint256)" "$who"), units $(word "$VAULT" "balanceOf(address,uint256)(uint256)" "$who" "$class")"
