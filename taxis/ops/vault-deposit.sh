#!/usr/bin/env bash
# The NFT's owner: put a lock's NFT into the vault for units of its class (`TaxisVault.deposit`), one unit a satoshi.
#   vault-deposit.sh <nft id>
# Approves the vault for the NFT, then deposits. Prints the class and the units held. `Ineligible`: not the owner,
# already in the vault, or the gate holds the lock to be tainted.
. "$(dirname "$0")/lib.sh"
id=${1:?the NFT id finalize.sh printed}
class=$(word "$GATE" "CLASS()(uint256)")
send "$NFT" "approve(address,uint256)" "$VAULT" "$id"
send "$VAULT" "deposit(uint256)" "$id"
echo "class $class"
echo "units $(word "$VAULT" "balanceOf(address,uint256)(uint256)" "$(me)" "$class")"
echo "wrapper (the ERC-20) $(word "$VAULT" "wrapper(uint256)(address)" "$class")"
