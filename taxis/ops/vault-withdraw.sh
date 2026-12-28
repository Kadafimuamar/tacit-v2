#!/usr/bin/env bash
# A holder of units: take an NFT out of the vault, burning as many units as its lock has satoshis (`TaxisVault.withdraw`).
#   vault-withdraw.sh <nft id>
# Any NFT the vault holds may be taken by anyone with the units: check the lock behind the one you take.
. "$(dirname "$0")/lib.sh"
id=${1:?the NFT id}
class=$(word "$GATE" "CLASS()(uint256)"); who=$(me)
send "$VAULT" "withdraw(uint256)" "$id"
echo "owner of $id: $(word "$NFT" "ownerOf(uint256)(address)" "$id")"
echo "units left $(word "$VAULT" "balanceOf(address,uint256)(uint256)" "$who" "$class")"
