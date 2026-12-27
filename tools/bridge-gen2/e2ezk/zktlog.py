#!/usr/bin/env python3
"""The native verifier's transcript, replayed and cut at its stage marks, for the stage contracts' differential tests.

    zktlog.py <oracle stderr with ZK_TLOG=1> <out.json>

`zk_oracle` (zk_oracle.rs) run with ZK_TLOG=1 prints, from the c7e7058 fork's own code, one line per transcript event of the
verification: `TLOG O <hex>` the bytes of one observation (compact.rs:97-100), `TLOG W <hex>` each squeezed word
(compact.rs:143-145), `TLOG S <name>` a stage mark (zk_verifier.rs:190, 204, 217; jagged_zk.rs:303-308: gkr, zerocheck, opening,
reduction, jagged_eval, whir, end). This replays the observations with an independent Python model of `CompactChallenger<
Keccak256Suite>` and requires every logged word to be the model's next word (a word the verifier drew and discarded by rejection
sampling is logged too, so the replay follows rejections exactly). It writes, for each mark, the transcript state there (state,
buffered bytes, words left, the form `ZkTranscript.save` writes) and the event counts between marks, and for each stage the list of
its events, so a stage contract can be started from the state at its mark and compared at the next one.

Only the first verification in the log is used (the oracle verifies the genuine proof first).
"""
import json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from keccak import keccak256  # noqa: E402

DOMAIN = b"ziren-koalabear-keccak-terminal-v1"
CAP = 100


class T:
    def __init__(self):
        self.state, self.buf, self.left = keccak256(DOMAIN), b"", 0

    def absorb(self, b):
        self.left = 0
        for x in b:
            self.buf += bytes([x])
            if len(self.buf) == CAP:
                self.fold()

    def fold(self):
        self.state, self.buf = keccak256(self.state + self.buf), b""

    def word(self):
        if self.left == 0:
            self.fold()
            self.left = 8
        at = 4 * (8 - self.left)
        self.left -= 1
        return int.from_bytes(self.state[at:at + 4], "little")

    def saved(self):
        return (self.state + bytes([len(self.buf), self.left]) + self.buf).hex()

    def snap(self):
        return {"digest": self.state.hex(), "buffered": self.buf.hex(), "words_left": self.left, "saved": self.saved()}


def main():
    t = T()
    marks = [{"name": "start", **t.snap(), "observed_bytes": 0, "words": 0}]
    events = {"start": []}
    cur, nb, nw, seen_end = "start", 0, 0, False
    for line in open(sys.argv[1], errors="replace"):
        if not line.startswith("TLOG "):
            continue
        kind, _, arg = line[5:].strip().partition(" ")
        if kind == "O":
            b = bytes.fromhex(arg)
            t.absorb(b)
            nb += len(b)
            events[cur].append(["O", arg])
        elif kind == "W":
            w = int(arg, 16)
            got = t.word()
            if got != w:
                raise SystemExit(f"replay disagrees at word {nw} in {cur}: log {w:08x}, model {got:08x}")
            nw += 1
            events[cur].append(["W", arg])
        elif kind == "S":
            if arg == "gkr" and len(marks) > 1:
                break  # a second verification starts
            marks.append({"name": arg, **t.snap(), "observed_bytes": nb, "words": nw})
            cur = arg
            events.setdefault(cur, [])
            if arg == "end":
                seen_end = True
                break
    if not seen_end:
        raise SystemExit("the log has no complete verification (no TLOG S end)")
    marks.append({"name": "final", **t.snap(), "observed_bytes": nb, "words": nw})
    json.dump({"marks": marks, "events": events}, open(sys.argv[2], "w"))
    for m in marks:
        print(f"{m['name']:12s} bytes {m['observed_bytes']:8d} words {m['words']:7d} state {m['digest'][:16]}")


if __name__ == "__main__":
    main()
