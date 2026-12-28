#!/usr/bin/env bash
# A maker agrees to act for a seat holder (`TaxisSeatDraw.serve`), before that holder names it (`holder-enlist.sh`).
#   maker-serve.sh <holder>
# Sent from the maker's account: the one that will register commitments and send shares.
. "$(dirname "$0")/lib.sh"
holder=${1:?the account of the seat holder}
send "$DRAW" "serve(address)" "$holder"
echo "$(me) acts for $(word "$DRAW" "actsFor(address)(address)" "$(me)")"
