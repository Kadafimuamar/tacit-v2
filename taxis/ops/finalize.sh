#!/usr/bin/env bash
# Anyone: issue the NFT of a shown payment (`TaxisSeatGate.finalize`), MINT_WAIT after it was shown and with
# MINT_CONFIRMATIONS blocks on its block on the relay's chain.
#   finalize.sh <payment id>
# Prints the NFT's id and owner. `TooSoon`: wait; `Capped`: the day's issues are used up, send it again later;
# `Interrupted`: the block left the relay's chain, call expire(paymentId) and show the payment again.
. "$(dirname "$0")/lib.sh"
id=${1:?the payment id show.sh printed}
p=$(call "$GATE" "pendingOf(bytes32)(address,uint48,uint64,uint64,uint32,uint64,bytes32,bytes32,bytes32,bytes32)" "$id")
key=$(sed -n 7p <<<"$p")
send "$GATE" "finalize(bytes32)" "$id"
nft=$(word "$GATE" "nftOf(bytes32)(uint256)" "$key")
echo "nft $nft"
echo "owner $(word "$NFT" "ownerOf(uint256)(address)" "$nft")"
