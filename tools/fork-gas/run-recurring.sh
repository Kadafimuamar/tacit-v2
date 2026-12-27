#!/bin/bash
# The recurring transactions (the two streams' publications, the header relay, the bridge verifier and gate, txBTC's calls, and the
# pool's and its helpers' extra calls) on both evm releases and both forks, with the least gas limit each one succeeds with, the
# relay again in a block of 60,000,000, and one pass with the state-gas tracer. Run it from a work directory that holds
#   bin/evm, bin/evm-1.17.11   go-ethereum's `evm` built from tags v1.17.12 and v1.17.11 (go build ./cmd/evm)
#   dl/geth/go-ethereum        the v1.17.12 checkout (two of its test files supply the system contracts t8n needs)
#   src/                       this repository, with the exports written (see export-all.sh)
# or name that directory in FORKGAS. At most JOBS (default 16) runner processes at a time. Results go to results/rec (plain runs
# and searches), results/rec-60m (block gas limit 60,000,000) and results/rec-state (state-gas tracer); logs to logs/rec.
# Then: python3 -I src/tools/fork-gas/fork-gas-tables-recurring.py results
cd "${FORKGAS:-$PWD}" || exit 1
R=results/rec
R60=results/rec-60m
RS=results/rec-state
L=logs/rec
P=src/contracts/poolv2/slow-mode
T=src/taxis/sol/fork-gas-out
G=src/tools/fork-gas/fork-gas.py
SYS="--system dl/geth/go-ethereum/cmd/evm/testdata/34/alloc.json --system dl/geth/go-ethereum/cmd/devp2p/internal/ethtest/testdata/genesis.json"
MAX=${JOBS:-16}
mkdir -p $R $R60 $RS $L
rm -f $L/done
# run <summary name> <export dir> <out dir> <runner arguments...>
run() {
  name=$1; dir=$2; out=$3; shift 3
  while [ "$(jobs -rp | wc -l)" -ge "$MAX" ]; do wait -n; done
  ( python3 -I $G $dir fg $out $SYS "$@" --summary $name > $L/$name.log 2>&1; echo "$name exit $?" >> $L/done ) &
}
STREAMS='^s(batch|pool)-stream-'
BRIDGE='^bridge(pool)?-(bridge-verify|gate-(attest|mint))'
SEAT='^seat(run|look|many)-'
MORE='^(gateout|box|escrow|more)-'
# a scenario is named <part>-<its name>: the relay's are relay-relay-<count>
RELAY_EDGES='^relay-relay-(first-001|001|012|02[0-4]|07[2-5]|08[3-6]|12[6-9]|13[0-6]|144)$'
for e in 12 11; do
  if [ $e = 12 ]; then EV="--evm v1.17.12=bin/evm"; else EV="--evm v1.17.11=bin/evm-1.17.11"; fi
  # every transaction at 16,777,216 and at 200,000,000
  run rec-streams-$e $P $R $EV --only "$STREAMS" --big-calls
  run rec-seq-$e     $P $R $EV --only '^s(batch|pool)-seq-'
  run rec-relay-$e   $P $R $EV --only '^relay-' --big-calls
  run rec-bridge-$e  $P $R $EV --only "$BRIDGE" --big-calls
  run rec-seat-$e    $T $R $EV --only "$SEAT" --big-calls
  run rec-taxis-$e   $P $R $EV --only '^taxis-' --big-calls
  run rec-more-$e    $P $R $EV --only "$MORE" --big-calls
  # three of the first measurement's scenarios, to be compared with its results.md
  run rec-repro-$e   $P $R $EV --only '^pool-(fast|shield|alone|slow-n256)$'
  # the relay in a block of 60,000,000: at 16,777,216, at 60,000,000, and at two limits above the block's
  run rec60-relay-$e $P $R60 $EV --only '^relay-' --big-calls --block-gas 60000000 --also-gas 60000001 --also-gas 61000000 --forks Amsterdam
  # the least gas limit each one succeeds with
  for f in Osaka Amsterdam; do
    run least-sbatch-$f-$e $P $R $EV --only '^sbatch-stream-' --sweep --least-calls --forks $f
    run least-spool-$f-$e  $P $R $EV --only '^spool-stream-' --sweep --least-calls --forks $f
    run least-relay-$f-$e  $P $R $EV --only "$RELAY_EDGES" --sweep --least-calls --forks $f
  done
  run least-bridge-$e $P $R $EV --only "$BRIDGE" --sweep --least-calls
  run least-seat-$e   $T $R $EV --only "$SEAT" --sweep --least-calls
  run least-taxis-$e  $P $R $EV --only '^taxis-' --sweep --least-calls
  run least-more-$e   $P $R $EV --only "$MORE" --sweep --least-calls
  run least60-relay-$e $P $R60 $EV --only '^relay-relay-07[2-5]$' --sweep --least-calls --block-gas 60000000 --forks Amsterdam
done
# what the opcodes charged as state gas (EIP-8037), one release, Amsterdam
ST="--evm v1.17.12=bin/evm --tracer src/tools/fork-gas/fork-gas-state.js --forks Amsterdam --big-calls"
run state-streams $P $RS $ST --only "$STREAMS"
run state-relay   $P $RS $ST --only '^relay-relay-(first-001|001|012|020|021|073|074|130|131)$'
run state-bridge  $P $RS $ST --only "$BRIDGE"
run state-seat    $T $RS $ST --only "$SEAT"
run state-taxis   $P $RS $ST --only '^taxis-'
run state-more    $P $RS $ST --only "$MORE"
wait
echo all done >> $L/done
