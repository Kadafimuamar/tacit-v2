#!/usr/bin/env bash
# Anyone: what the chain says about a lock.
#   lock-state.sh <seed>
. "$(dirname "$0")/lib.sh"
seed=${1:?the seed of the lock}
members "$seed"
names=(none drawn listed dropped)
echo "state ${names[$STATE]}, asker $ASKER, drawn at block $DRAWN_AT, beacon $BEACON"
echo "tainted $(word "$DRAW" "tainted(bytes32)(bool)" "$seed"), complete $(word "$DRAW" "complete(bytes32)(bool)" "$seed")"
for i in "${!MAKERS[@]}"; do
  echo "slot $i maker ${MAKERS[$i]} holder ${HOLDERS[$i]}"
  echo "  commitment ${COMMITMENTS[$i]}"
  echo "  note $(word "$DRAW" "noteOf(bytes32,uint256)(bytes32)" "$seed" "$i") vouched by (bit v = slot v) $(word "$DRAW" "vouchesOf(bytes32,uint256)(uint256)" "$seed" "$i")"
done
key=$(word "$GATE" "outputKeyOf(bytes32)(bytes32)" "$seed")
echo "output key $key"
if [ "$key" != 0x0000000000000000000000000000000000000000000000000000000000000000 ]; then
  call "$GATE" "reservationOf(bytes32)(address,uint64,bytes32)" "$key" | tr '\n' ' ' | awk '{print "reserved for " $1 ", sats " $2 ", reference " $NF}'
  echo "nft $(word "$GATE" "nftOf(bytes32)(uint256)" "$key")"
  echo "redeem key $(word "$GATE" "redeemKeyOf(bytes32)(bytes32)" "$seed")"
fi
