#!/usr/bin/env bash
# A maker registers commitments, one for each lock it may be drawn for (`TaxisSeatDraw.arm`). They count from the next epoch.
#   maker-arm.sh <count> <seed dir>
# Draws <count> seeds (`taxis-ops-maker commit`), keeps each in <seed dir>/<commitment>.hex (mode 0600) and sends one
# `arm`. Keep the seed files private and backed up until their locks' files are made: a lost seed is a lock the maker
# cannot serve (`disarm` gives up the unused ones). Prints the commitments and the transaction.
. "$(dirname "$0")/lib.sh"
count=${1:?how many commitments}; dir=${2:?the directory that keeps the seeds}
mkdir -p "$dir"; chmod 700 "$dir"
all=""
for _ in $(seq "$count"); do
  tmp="$dir/new.$$.hex"
  c=$("$MAKER_TOOL" commit "$tmp")
  mv "$tmp" "$dir/${c#0x}.hex"
  all+="${all:+,}$c"; echo "commitment $c"
done
send "$DRAW" "arm(bytes32[])" "[$all]"
call "$DRAW" "armed(address)(uint256,uint256,bool)" "$(me)" | tr '\n' ' ' | awk '{print "registered " $1 ", used " $2 ", ready for a draw now: " $3}'
