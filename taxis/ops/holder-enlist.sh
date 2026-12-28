#!/usr/bin/env bash
# A seat holder names the maker that makes shares for its seat (`TaxisSeatDraw.enlist`). It counts from the next epoch.
#   holder-enlist.sh <maker>
# Sent from the holder's account (the house's account names the house's maker the same way). The maker must have
# agreed first (`maker-serve.sh`), unless the holder names itself. `Taken`: the maker already serves a holder.
. "$(dirname "$0")/lib.sh"
maker=${1:?the account of the maker}
send "$DRAW" "enlist(address)" "$maker"
echo "holder $(word "$DRAW" "holderOf(address)(address)" "$maker") named maker $maker; in force from epoch $(( $(word "$DRAW" "epoch()(uint256)") + 1 ))"
