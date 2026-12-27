#!/bin/bash
# Every exported scenario on both evm releases and both forks (Osaka, Amsterdam), then the sweeps: one background job per
# summary file. Run it from a work directory that holds
#   bin/evm, bin/evm-1.17.11   go-ethereum's `evm` built from tags v1.17.12 and v1.17.11 (go build ./cmd/evm)
#   dl/geth/go-ethereum        the v1.17.12 checkout (two of its test files supply the system contracts t8n needs)
#   src/                       this repository, with the exports written (see export-all.sh)
# or name that directory in FORKGAS. Results go to results/final, logs to logs/final. About five minutes on 44 cores.
# Then: python3 -I src/tools/fork-gas/fork-gas-tables.py results/final
cd "${FORKGAS:-$PWD}" || exit 1
R=results/final
P=src/contracts/poolv2/slow-mode
T=src/taxis/sol/fork-gas-out
G=src/tools/fork-gas/fork-gas.py
SYS="--system dl/geth/go-ethereum/cmd/evm/testdata/34/alloc.json --system dl/geth/go-ethereum/cmd/devp2p/internal/ethtest/testdata/genesis.json"
EVMS="--evm v1.17.12=bin/evm --evm v1.17.11=bin/evm-1.17.11"
mkdir -p $R logs/final
rm -f logs/final/done
run() { name=$1; shift; ( python3 -I $G "$@" --summary $name > logs/final/$name.log 2>&1; echo "$name exit $?" >> logs/final/done ) & }
run summary-base           $P fg $R $SYS $EVMS --only '^(pool|bridge)-'
run summary-zk             $P fg $R $SYS $EVMS --only '^zk-'
run summary-seat           $T fg $R $SYS $EVMS
run sweep-tripdead-works   $P fg $R $SYS $EVMS --only 'tripdead-works' --sweep
run least-tripdead-stopped $P fg $R $SYS $EVMS --only 'tripdead-stopped' --sweep
run least-create           $P fg $R $SYS $EVMS --only '^(pool|bridge)-create' --sweep
run least-seat             $T fg $R $SYS $EVMS --sweep
run least-zk-12            $P fg $R $SYS --evm v1.17.12=bin/evm --only '^zk-' --sweep
run least-zk-11            $P fg $R $SYS --evm v1.17.11=bin/evm-1.17.11 --only '^zk-' --sweep
wait
echo all done >> logs/final/done
