#!/bin/bash
# Bridge gen-2, on the CPU-only Vast box: executor-only runs of the bridge guests (new e4e7f03c builds and the pinned 9dad0989 builds) on the six
# smoke witnesses. Logs to /root/c/exec/<build>-<stream>.log; stdin.bin of each stream to /root/c/stdin/.
set -uo pipefail
export RUST_MIN_STACK=67108864
X=/root/c/target-prove/release/examples/exec_dump
S=/root/c/g/contracts/ziren/pool-s/streams
mkdir -p /root/c/exec /root/c/stdin /root/c/elf
cp /root/c/w-e4e7-a/out/pool_s_relay_ziren /root/c/elf/relay-e4e7.elf
cp /root/c/w-e4e7-a/out/pool_s_mint_ziren /root/c/elf/mint-e4e7.elf
cp /root/repro/w-guests/out/pool_s_relay_ziren /root/c/elf/relay-9dad.elf
cp /root/repro/w-guests/out/pool_s_mint_ziren /root/c/elf/mint-9dad.elf
sha256sum /root/c/elf/*.elf > /root/c/elf/SHA256SUMS
for build in e4e7 9dad; do
  for g in relay mint; do
    for w in trivial rich noop-refused; do
      name=$g-$w
      pv=$S/$name.pv.hex
      extra="--write-stdin /root/c/stdin/$name.bin"
      [ "$w" = noop-refused ] || extra="$extra --expect $pv"
      echo "== $build $name $(date -u +%T)" 
      python3 /root/c/rss-run.py $X /root/c/elf/$g-$build.elf $S/$name.stream $extra > /root/c/exec/$build-$name.log 2> /root/c/exec/$build-$name.err
      echo "   exit $?  $(grep -E 'EXEC_OK|EXEC_ERR|PV_MATCH|PV_MISMATCH' /root/c/exec/$build-$name.log | tr '\n' ' ')"
      grep -E '^RSS_MAX|^WALL' /root/c/exec/$build-$name.err | tr '\n' ' '; echo
    done
  done
done
echo EXEC_ALL_DONE
