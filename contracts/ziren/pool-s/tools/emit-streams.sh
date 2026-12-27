#!/usr/bin/env bash
# Writes the six comparison witness streams (relay/mint x noop-refused/trivial/rich) and their natively computed public values into $1.
# Copies cxfer-core to a scratch directory, appends tools/emit_streams_test.rs to the end of gate_mirror.rs's test module there,
# and runs that one test. The committed cxfer-core is never modified.
set -euo pipefail
out=$(realpath -m "$1")
here=$(cd "$(dirname "$0")" && pwd)
core="$here/../../../sp1/pool-s/cxfer-core"
work=$(mktemp -d "${TMPDIR:-/tmp}/emit-streams.XXXXXX")
mkdir -p "$out" "$work/sp1/pool-s"
cp -r "$core" "$work/sp1/pool-s/cxfer-core"
cp -rL "$core/../fixtures" "$work/sp1/pool-s/fixtures"
rm -rf "$work/sp1/pool-s/cxfer-core/target"
f="$work/sp1/pool-s/cxfer-core/src/gate_mirror.rs"
# the file ends with the closing brace of `mod tests`: drop it, append the emitter (which closes the module itself)
test "$(tail -n1 "$f")" = "}"
head -n -1 "$f" > "$f.new" && cat "$here/emit_streams_test.rs" >> "$f.new" && mv "$f.new" "$f"
(cd "$work/sp1/pool-s/cxfer-core" && EMIT_STREAMS_DIR="$out" cargo test --release --locked --lib emit_ziren_comparison_streams -- --exact gate_mirror::tests::emit_ziren_comparison_streams --nocapture)
ls -l "$out"
