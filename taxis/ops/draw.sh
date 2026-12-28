#!/usr/bin/env bash
# Anyone: draw the next lock asked for in the epoch before (`TaxisSeatDraw.draw`), once the randomness is kept.
#   draw.sh
# Prints the lock's seed, its makers and its deadlines, or says that no lock came of the asking (`reclaim` then).
. "$(dirname "$0")/lib.sh"
out=$(call "$DRAW" "draw()(bytes32,bool)" 2>&1) || { why "$out"; exit 1; }
seed=$(sed -n 1p <<<"$out"); drawn=$(sed -n 2p <<<"$out")
send "$DRAW" "draw()"
if [ "$drawn" != true ]; then echo "no lock came of this asking (too few makers ready): its deposit is reclaimed with reclaim(epoch, index)"; exit 0; fi
members "$seed"
[ "$STATE" = 1 ] || die "the draw landed, but $seed is not a drawn lock: another draw came first; read the Drawn events"
echo "seed $seed"
echo "asker $ASKER"
for i in "${!MAKERS[@]}"; do echo "slot $i maker ${MAKERS[$i]} holder ${HOLDERS[$i]} commitment ${COMMITMENTS[$i]}"; done
echo "beacon $BEACON"
echo "shares by block $((DRAWN_AT + $(word "$DRAW" "SHARE_BLOCKS()(uint256)"))), vouches by block $((DRAWN_AT + $(word "$DRAW" "LIST_BLOCKS()(uint256)")))"
