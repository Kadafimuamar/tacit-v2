// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {console2, Vm} from "forge-std/Test.sol";
import {BitcoinHeaderRelay, BitcoinHeaderRelayBase} from "../../src/BitcoinHeaderRelay.sol";
import {UnpackedRelay, UnpackedRelayBase} from "./RelayUnpacked.sol";
import {IRelay, IWindows, Pair, Bytes80, PackedX, UnpackedX, PackedUnminedX, UnpackedUnminedX} from "./RelayPackLib.sol";
import {DeployHeaderRelay} from "../../script/DeployHeaderRelay.s.sol";
import {RelayPinned} from "../../script/RelayPinned.sol";

/// Random call sequences against the packed relay and the relay before the change, side by side.
///
/// A sequence deploys the pair on one checkpoint and gives both the same `advanceTip` inputs, one after the other: new blocks
/// on the tip and on older blocks (forks, ties at equal work, reorgs), batches of 1 to 24, headers the relay already holds,
/// input that is not whole headers, unknown parents, headers that do not link, wrong proof of work or nBits, timestamps on
/// the wrong side of the median time past or the two-hour limit, and gaps long enough to start a quarantine. Each call must
/// give the same success or the same revert bytes and the same events on both. After each call every global view, every
/// per-block view of the blocks the call touched and of a sample of every hash seen so far (stored, refused, the checkpoint,
/// its ancestors, zero, unknown), and `verifyBlock` over header runs (good, and wrong in height, depth, length, linkage or
/// content) must return the same bytes on both; every eighth call and at the end, every hash seen is compared.
///
/// The model below only builds input: it does not predict the relay. What a call did is read back from the relays.
abstract contract Sequences is Pair {
    struct Blk {
        bytes32 parent;
        uint32 height;
        uint32 ts;
        uint32 bits;
        uint32 epochStart;
        bool stored;
    }

    uint32 constant TS0 = 1_790_000_000;
    uint256 constant EASY = uint256(0x7fffff) << 232;
    uint32 constant EASY_BITS = 0x207fffff;
    uint256 constant MAINNET_LIMIT = uint256(0xffff) << 208;

    mapping(bytes32 => Blk) internal blk;
    mapping(bytes32 => bytes) internal hdr;
    bytes32[] internal stored;
    bytes32[] internal seen;
    mapping(bytes32 => bool) internal isSeen;
    bytes32 internal anchor;
    bytes32 internal mTip;
    /// proof of work is checked: headers are ground until the hash meets EASY
    bool internal mined;
    uint256 internal seqId;

    // what the sequences did
    uint256 internal nSeq;
    uint256 internal nAccepted;
    uint256 internal nRefused;
    uint256 internal nHeadersStored;
    uint256 internal nMulti;
    uint256 internal nTipMoves;
    uint256 internal nReorgs;
    uint256 internal nTies;
    uint256 internal nQuarantines;
    uint256 internal nBoundaryBlocks;
    uint256 internal nBoundaryReorgs;
    uint256 internal nSplitTargets;
    uint256 internal nVerifyOk;
    uint256 internal nVerifyRefused;
    mapping(bytes4 => uint256) internal refusedBy;
    mapping(bytes4 => uint256) internal verifyRefusedBy;

    // ───────────── a pair on a checkpoint ─────────────

    function _dec(uint32 bits) internal pure returns (uint256) {
        return uint256(bits & 0x7fffff) << (8 * ((bits >> 24) - 3));
    }

    function _ancestors(uint256 seed) internal view returns (bytes32[] memory h, uint32[] memory t) {
        h = new bytes32[](10);
        t = new uint32[](10);
        uint32 at = TS0;
        for (uint256 i; i < 10; ++i) {
            h[i] = keccak256(abi.encode("ancestor", seqId, seed, i));
            at -= uint32(1 + uint256(keccak256(abi.encode(seed, "gap", i))) % 1200);
            t[i] = at;
        }
    }

    function _deployOn(uint256 limit, UnpackedRelayBase.Checkpoint memory c, bytes32[] memory h, uint32[] memory t) internal {
        bytes memory args = abi.encode(limit, c, h, t);
        bool ok = mined
            ? _deploy(type(UnpackedX).creationCode, type(PackedX).creationCode, args)
            : _deploy(type(UnpackedUnminedX).creationCode, type(PackedUnminedX).creationCode, args);
        require(ok, "the sequence's checkpoint was refused");
    }

    /// A new pair on a checkpoint at `height` (its epoch starts at the multiple of 2016 below), timed TS0.
    function _start(uint256 seed, bool mined_, uint256 limit, uint256 height, uint32 bits, uint32 epochTs, uint256 work) internal {
        ++seqId;
        mined = mined_;
        windows = true;
        delete stored;
        delete seen;
        anchor = keccak256(abi.encode("anchor", seqId, seed));
        (bytes32[] memory h, uint32[] memory t) = _ancestors(seed);
        _deployOn(limit, UnpackedRelayBase.Checkpoint(height - height % 2016, _dec(bits), epochTs, anchor, height, work, TS0), h, t);

        cpH = height;
        mTip = anchor;
        blk[anchor] = Blk(h[0], uint32(height), TS0, bits, epochTs, true);
        stored.push(anchor);
        _see(anchor);
        for (uint256 i; i < 10; ++i) {
            blk[h[i]] = Blk(i < 9 ? h[i + 1] : bytes32(0), 0, t[i], 0, 0, false);
            _see(h[i]);
        }
        _see(bytes32(0));
        _see(keccak256(abi.encode("never", seed)));
        _constants();
        _globals(true, seed);
        _all(seed);
    }

    function _see(bytes32 h) internal {
        if (!isSeen[keccak256(abi.encode(seqId, h))]) {
            isSeen[keccak256(abi.encode(seqId, h))] = true;
            seen.push(h);
        }
    }

    function _all(uint256 r) internal {
        uint256 c = seen.length;
        for (uint256 i; i < c; ++i) {
            _hash(seen[i], uint256(keccak256(abi.encode(r, i))));
        }
    }

    function _pass(uint256 secs, uint256 r) internal {
        if (secs == 0) return;
        vm.warp(block.timestamp + secs);
        vm.roll(block.number + secs / 12 + r % 3);
    }

    // ───────────── building headers ─────────────

    /// Bitcoin's median time past at `at`, from the model.
    function _mtp(bytes32 at) internal view returns (uint32) {
        uint32[11] memory w;
        uint256 c;
        bytes32 cur = at;
        while (c < 11 && cur != bytes32(0)) {
            uint32 t = blk[cur].ts;
            if (t == 0) break;
            w[c++] = t;
            cur = blk[cur].parent;
        }
        for (uint256 i = 1; i < c; ++i) {
            uint32 key = w[i];
            uint256 j = i;
            while (j > 0 && w[j - 1] > key) {
                w[j] = w[j - 1];
                --j;
            }
            w[j] = key;
        }
        return w[c / 2];
    }

    /// A time the relay accepts on `p`: above the median time past and at most two hours past the clock. `r` picks the lowest,
    /// the highest, one near the clock (a live block) or any in between.
    function _time(bytes32 p, uint256 r) internal view returns (uint32) {
        uint256 m = _mtp(p);
        uint256 hi = block.timestamp + 7200;
        if (m >= hi) return uint32(m + 1);
        uint256 k = r % 5;
        if (k == 0) return uint32(m + 1);
        if (k == 1) return uint32(hi);
        if (k < 4) {
            uint256 t = block.timestamp - (r >> 8) % 900;
            return uint32(t > m ? t : m + 1);
        }
        return uint32(m + 1 + (r >> 8) % (hi - m));
    }

    /// The nBits the relay requires of a child of `p`, by the arithmetic of the relay before the change.
    function _bitsFor(bytes32 p) internal view returns (uint32) {
        Blk memory b = blk[p];
        if ((uint256(b.height) + 1) % 2016 != 0) return b.bits;
        (bool ok, bytes memory r) = o.staticcall(abi.encodeCall(IWindows.x_bitsToTarget, (b.bits)));
        if (!ok) return b.bits;
        (ok, r) = o.staticcall(abi.encodeCall(IWindows.x_retarget, (abi.decode(r, (uint256)), b.epochStart, b.ts)));
        if (!ok) return b.bits;
        return IWindows(o).x_targetToCompact(abi.decode(r, (uint256)));
    }

    /// One header on `p`, entered in the model. Where proof of work is checked the nonce is ground until the hash meets the
    /// easy target, or misses it when `meet` is false.
    function _put(bytes32 p, bytes32 merkle, uint32 ts, uint32 bits, bool meet) internal returns (bytes32 hash) {
        bytes memory h;
        for (uint32 nonce;; ++nonce) {
            h = abi.encodePacked(Bytes80.le(0x20000000), p, merkle, Bytes80.le(ts), Bytes80.le(bits), Bytes80.le(nonce));
            hash = Bytes80.hash(h);
            if (!mined || (Bytes80.asNumber(hash) <= EASY) == meet) break;
        }
        if (blk[hash].ts == 0) {
            Blk memory b = blk[p];
            uint32 hh = b.height + 1;
            blk[hash] = Blk(p, hh, ts, bits, hh % 2016 == 0 ? ts : b.epochStart, false);
            hdr[hash] = h;
        }
    }

    /// One header the relay should accept on `p`.
    function _child(bytes32 p, uint256 salt, uint256 r) internal returns (bytes32) {
        return _put(p, bytes32(salt), _time(p, r), _bitsFor(p), true);
    }

    /// `len` headers the relay should accept, the first on `p`.
    function _chain(bytes32 p, uint256 len, uint256 r) internal returns (bytes memory batch, bytes32[] memory hs) {
        hs = new bytes32[](len);
        for (uint256 i; i < len; ++i) {
            uint256 q = uint256(keccak256(abi.encode(r, i)));
            bytes32 hh = _child(p, q, q >> 16);
            hs[i] = hh;
            batch = bytes.concat(batch, hdr[hh]);
            p = hh;
        }
    }

    function _join(bytes32[] memory a, bytes32 b) internal pure returns (bytes32[] memory out) {
        out = new bytes32[](a.length + 1);
        for (uint256 i; i < a.length; ++i) {
            out[i] = a[i];
        }
        out[a.length] = b;
    }

    function _pick(uint256 r) internal view returns (bytes32) {
        uint256 k = r % 8;
        if (k < 3) return mTip;
        uint256 len = stored.length;
        if (k < 6) {
            uint256 back = (r >> 4) % 8;
            return stored[len - 1 - (back < len ? back : len - 1)];
        }
        if (k == 6) return stored[(r >> 4) % len];
        return mTip == anchor ? anchor : blk[mTip].parent;
    }

    function _len(uint256 r) internal pure returns (uint256) {
        return r % 16 == 0 ? 12 : 1 + (r >> 4) % 5;
    }

    // ───────────── one input ─────────────

    /// `whole`: the batch is exactly the headers `hs`, in order (so if the relay accepts it, those are stored).
    function _input(uint256 kind, uint256 r) internal returns (bytes memory batch, bytes32[] memory hs, bool whole) {
        whole = true;
        bytes32 p = _pick(r);
        if (kind < 9) {
            // new blocks on a stored block
            (batch, hs) = _chain(p, _len(r >> 16), r >> 32);
        } else if (kind < 12) {
            // a fork that ends level with the tip (a tie where the work is equal), or one block above it
            uint256 th = blk[mTip].height;
            uint256 ph = blk[p].height;
            uint256 len = th > ph ? th - ph + (kind == 11 ? 1 : 0) : 1;
            (batch, hs) = _chain(p, len > 24 ? 24 : len, r >> 32);
        } else if (kind < 14) {
            // headers the relay already holds, alone or with new ones on top
            uint256 k = 1 + (r >> 16) % 6;
            bytes32[] memory run = new bytes32[](k);
            uint256 got;
            for (bytes32 w = p; got < k && w != anchor; w = blk[w].parent) {
                run[got++] = w;
            }
            hs = new bytes32[](got);
            for (uint256 i; i < got; ++i) {
                hs[i] = run[got - 1 - i];
                batch = bytes.concat(batch, hdr[hs[i]]);
            }
            if (kind == 13 || got == 0) {
                (bytes memory more, bytes32[] memory mh) = _chain(p, 1 + (r >> 24) % 3, r >> 32);
                batch = bytes.concat(batch, more);
                for (uint256 i; i < mh.length; ++i) {
                    hs = _join(hs, mh[i]);
                }
            }
        } else if (kind == 14) {
            // not whole headers
            whole = false;
            (batch, hs) = _chain(p, 2, r >> 32);
            uint256 v = (r >> 16) % 6;
            if (v == 0) batch = "";
            else if (v == 1) batch = _cut(batch, 79);
            else if (v == 2) batch = _cut(batch, 81);
            else if (v == 3) batch = _cut(batch, 159);
            else if (v == 4) batch = new bytes(80);
            else batch = bytes.concat(batch, bytes1(0));
        } else if (kind == 15) {
            // a parent the relay does not hold
            uint256 v = (r >> 16) % 5;
            uint32 bits = blk[anchor].bits;
            if (v == 0) p = keccak256(abi.encode("nowhere", r));
            else if (v == 1) p = bytes32(0);
            else if (v == 2) p = blk[_walk(anchor, 1 + (r >> 24) % 10)].ts != 0 ? _walk(anchor, 1 + (r >> 24) % 10) : blk[anchor].parent;
            else if (v == 3) p = _child(p, r, r >> 40); // a block built and never sent
            else p = _unstored(r >> 24);
            hs = new bytes32[](1);
            hs[0] = _put(p, bytes32(r >> 8), uint32(block.timestamp), blk[p].ts != 0 && blk[p].bits != 0 ? _bitsFor(p) : bits, true);
            batch = hdr[hs[0]];
        } else if (kind == 16) {
            // headers that do not link
            uint256 v = (r >> 16) % 4;
            bytes32 a1 = _child(p, r, r >> 40);
            bytes32 b1 = _child(p, r >> 1, r >> 48);
            bytes32 a2 = _child(a1, r >> 2, r >> 56);
            hs = new bytes32[](v == 3 ? 3 : 2);
            if (v == 0) (hs[0], hs[1]) = (a1, b1);
            else if (v == 1) (hs[0], hs[1]) = (a1, a1);
            else if (v == 2) (hs[0], hs[1]) = (a2, a1);
            else (hs[0], hs[1], hs[2]) = (a1, a2, b1);
            for (uint256 i; i < hs.length; ++i) {
                batch = bytes.concat(batch, hdr[hs[i]]);
            }
        } else if (kind == 17 || kind == 18) {
            // a header with the wrong proof of work or nBits (17) or a time the relay refuses (18), alone or closing a chain
            uint256 lead = (r >> 16) % 3;
            if (lead != 0) {
                (batch, hs) = _chain(p, lead, r >> 32);
                p = hs[lead - 1];
            }
            bytes32 bad;
            if (kind == 17) {
                uint256 v = (r >> 24) % 3;
                if (mined && v == 0) bad = _put(p, bytes32(r), _time(p, r >> 40), _bitsFor(p), false);
                else bad = _put(p, bytes32(r), _time(p, r >> 40), _wrongBits(_bitsFor(p), blk[p].bits, r >> 64), true);
            } else {
                uint256 v = (r >> 24) % 4;
                uint256 m = _mtp(p);
                uint256 ts = v == 0 ? m : v == 1 ? m - 1 - (r >> 64) % 1000 : v == 2 ? block.timestamp + 7201 : block.timestamp + 7201 + (r >> 64) % 100000;
                bad = _put(p, bytes32(r), uint32(ts), _bitsFor(p), true);
            }
            hs = _join(hs, bad);
            batch = bytes.concat(batch, hdr[bad]);
        } else if (kind == 19) {
            // a gap longer than the fed time, then the tip moves: a quarantine
            _pass(4 hours + (r >> 16) % 26 hours, r);
            (batch, hs) = _chain(mTip, _len(r >> 40), r >> 48);
        } else {
            // the tip grows
            (batch, hs) = _chain(mTip, 1 + (r >> 16) % 3, r >> 32);
        }
    }

    function _cut(bytes memory b, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len && i < b.length; ++i) {
            out[i] = b[i];
        }
    }

    function _walk(bytes32 from, uint256 steps) internal view returns (bytes32 w) {
        w = from;
        for (uint256 i; i < steps && w != bytes32(0); ++i) {
            w = blk[w].parent;
        }
    }

    /// A block of the model the relays do not hold (a header a refused call carried, or one never sent), else a made-up hash.
    function _unstored(uint256 r) internal view returns (bytes32) {
        uint256 c = seen.length;
        for (uint256 i; i < 12; ++i) {
            bytes32 h = seen[uint256(keccak256(abi.encode(r, i))) % c];
            if (blk[h].bits != 0 && !blk[h].stored) return h;
        }
        return keccak256(abi.encode("nowhere", r));
    }

    /// nBits that are not `right`: its neighbours, another exponent, the parent's where the two differ, and encodings the
    /// decode refuses (zero, a sign bit, an exponent above 32).
    function _wrongBits(uint32 right, uint32 parentBits, uint256 r) internal pure returns (uint32) {
        uint32[14] memory w = [
            right ^ 1,
            right + 0x01000000,
            right - 0x01000000,
            right | 0x00800000,
            parentBits == right ? right ^ 0x100 : parentBits,
            0,
            0x20000000,
            0x2100ffff,
            0x2200007f,
            0xff7fffff,
            0x1d00ffff,
            0x207ffffe,
            0x1f7fffff,
            (right & 0xff000000) | ((right & 0x7fffff) >> 8)
        ];
        uint32 got = w[r % 14];
        return got == right ? right ^ 2 : got;
    }

    // ───────────── one call, on both ─────────────

    function _advance(bytes memory batch, bytes32[] memory hs, bool whole) internal {
        bytes32 before = mTip;
        uint64 q = IRelay(o).quarantineEnd();
        (bool ok, bytes memory ret) = _send(abi.encodeCall(IRelay.advanceTip, (batch)));
        for (uint256 i; i < hs.length; ++i) {
            _see(hs[i]);
        }
        if (!ok) {
            ++nRefused;
            ++refusedBy[_sel(ret)];
            return;
        }
        require(whole, "the relays took input that is not whole headers");
        ++nAccepted;
        if (hs.length > 1) ++nMulti;
        for (uint256 i; i < hs.length; ++i) {
            Blk storage b = blk[hs[i]];
            if (!b.stored) {
                b.stored = true;
                stored.push(hs[i]);
                ++nHeadersStored;
                if (b.height % 2016 == 0) ++nBoundaryBlocks;
            }
        }
        bytes32 last = hs[hs.length - 1];
        bytes32 tipNow = IRelay(o).tip();
        if (tipNow != before) {
            ++nTipMoves;
            bytes32 f = _fork(before, tipNow);
            if (f != before) {
                ++nReorgs;
                // both branches crossed a retarget boundary above their fork point
                uint256 boundary = (uint256(blk[f].height) / 2016 + 1) * 2016;
                if (blk[before].height >= boundary && blk[tipNow].height >= boundary) {
                    ++nBoundaryReorgs;
                    if (blk[_at(before, boundary)].bits != blk[_at(tipNow, boundary)].bits) ++nSplitTargets;
                }
            }
        } else if (last != before && IRelay(o).blockWork(last) == IRelay(o).tipWork()) {
            ++nTies;
        }
        if (IRelay(o).quarantineEnd() != q) ++nQuarantines;
        mTip = tipNow;
    }

    function _at(bytes32 from, uint256 height) internal view returns (bytes32 w) {
        w = from;
        while (blk[w].height > height) {
            w = blk[w].parent;
        }
    }

    function _fork(bytes32 a, bytes32 b) internal view returns (bytes32) {
        a = _at(a, blk[b].height);
        b = _at(b, blk[a].height);
        while (a != b) {
            (a, b) = (blk[a].parent, blk[b].parent);
        }
        return a;
    }

    // ───────────── verifyBlock ─────────────

    function _vb(bytes memory run, uint256 height, uint256 confirmations) internal {
        (bool ok, bytes memory ret) = _v(abi.encodeCall(IRelay.verifyBlock, (run, height, confirmations)));
        if (ok) {
            ++nVerifyOk;
        } else {
            ++nVerifyRefused;
            ++verifyRefusedBy[_sel(ret)];
        }
    }

    /// A run of up to `want` stored headers that ends at `end`, given to `verifyBlock` with a height and a depth picked by
    /// `r` (right or wrong), and once more damaged.
    function _runAt(bytes32 end, uint256 want, uint256 r) internal {
        bytes32[] memory run = new bytes32[](want);
        uint256 got;
        for (bytes32 w = end; got < want && w != anchor && hdr[w].length != 0; w = blk[w].parent) {
            run[got++] = w;
        }
        if (got == 0) return;
        bytes memory data;
        for (uint256 i = got; i != 0; --i) {
            data = bytes.concat(data, hdr[run[i - 1]]);
        }
        uint256 first = blk[run[got - 1]].height;
        uint256 hv = (r >> 16) % 6;
        _vb(data, hv < 4 ? first : hv == 4 ? first + 1 : first - 1, _depth(got, r));
        _damaged(end, data, first, got >= 3 ? bytes.concat(hdr[run[got - 1]], hdr[run[0]]) : bytes(""), r >> 24);
    }

    function _depth(uint256 got, uint256 r) internal pure returns (uint256) {
        uint256 v = r % 4;
        return v == 0 ? got - 1 : v == 1 ? got : v == 2 ? 0 : (r >> 8) % got;
    }

    /// `data` is a good run whose first header is at `first` and whose last is `end`; `gapped` is its first and last header
    /// with the ones between left out (empty when there are none).
    function _damaged(bytes32 end, bytes memory data, uint256 first, bytes memory gapped, uint256 r) internal {
        uint256 m = r % 8;
        if (m == 0) {
            _vb(_cut(data, data.length - 1), first, 0);
        } else if (m == 1 && gapped.length != 0) {
            _vb(gapped, first, 0);
        } else if (m == 2) {
            bytes memory x = bytes.concat(data);
            x[72] = bytes1(uint8(x[72]) ^ 1); // the first header's nBits: another hash, one the relay does not hold
            _vb(x, first, 0);
        } else if (m == 3) {
            bytes32 child = _child(end, r, r >> 40); // links, never sent
            _vb(bytes.concat(data, hdr[child]), first, data.length / 80);
        } else if (m == 4) {
            _vb("", first, 0);
        } else if (m == 5) {
            _vb(data, first, type(uint256).max);
        }
    }

    function _runs(uint256 r) internal {
        bytes32 end = mTip;
        for (uint256 k = r % 9; k != 0 && end != anchor; --k) {
            end = blk[end].parent;
        }
        _runAt(end, 1 + (r >> 8) % 7, r >> 16);
        if ((r >> 4) % 3 == 0) _runAt(stored[(r >> 96) % stored.length], 1 + (r >> 104) % 4, r >> 112);
    }

    // ───────────── a sequence ─────────────

    function _after(bytes32[] memory hs, bytes32 before, uint256 r, bool all) internal {
        _globals(all, r);
        if (all) {
            _all(r);
        } else {
            for (uint256 i; i < hs.length; ++i) {
                _hash(hs[i], uint256(keccak256(abi.encode(r, "b", i))));
            }
            _hash(mTip, r);
            _hash(before, r >> 8);
            uint256 c = seen.length;
            for (uint256 i; i < 10; ++i) {
                uint256 q = uint256(keccak256(abi.encode(r, i)));
                _hash(seen[q % c], q >> 32);
            }
        }
        _hash(keccak256(abi.encode("nowhere", r)), r >> 16);
    }

    function _sequence(uint256 seed, uint256 ops, uint256 fullEvery) internal {
        uint24[12] memory waits = [uint24(0), 0, 12, 12, 600, 600, 600, 1800, 3600, 3 hours + 1, 4 hours, 30 hours];
        for (uint256 op; op < ops; ++op) {
            uint256 r = uint256(keccak256(abi.encode(seed, op)));
            _pass(waits[r % 12], r >> 4);
            bytes32 before = mTip;
            (bytes memory batch, bytes32[] memory hs, bool whole) = _input((r >> 8) % 24, uint256(keccak256(abi.encode(r, "input"))));
            _advance(batch, hs, whole);
            _runs(uint256(keccak256(abi.encode(r, "runs"))));
            _after(hs, before, uint256(keccak256(abi.encode(r, "views"))), (op + 1) % fullEvery == 0 || op + 1 == ops);
        }
        ++nSeq;
    }

    function _report(string memory name) internal view {
        console2.log(name);
        console2.log("  sequences", nSeq);
        console2.log("  state-changing calls answered alike (advanceTip and the two constructors of each sequence)", nSends);
        console2.log("    advanceTip accepted", nAccepted, "refused", nRefused);
        console2.log("    headers stored", nHeadersStored, "calls with more than one header", nMulti);
        console2.log("    events alike", nEvents);
        console2.log("  view calls answered alike", nViews);
        console2.log("    of them verifyBlock: accepted", nVerifyOk, "refused", nVerifyRefused);
        console2.log("  tip changes", nTipMoves, "of them reorgs", nReorgs);
        console2.log("  forks left at equal work (ties)", nTies);
        console2.log("  quarantines started or extended", nQuarantines);
        console2.log("  blocks stored at a retarget boundary", nBoundaryBlocks);
        console2.log("  reorgs between branches that each crossed the boundary", nBoundaryReorgs, "with different targets", nSplitTargets);
        console2.log("  advanceTip refusals: InvalidChainLength", refusedBy[BitcoinHeaderRelayBase.InvalidChainLength.selector]);
        console2.log("    UnknownParent", refusedBy[BitcoinHeaderRelayBase.UnknownParent.selector]);
        console2.log("    InvalidHeaderChain", refusedBy[BitcoinHeaderRelayBase.InvalidHeaderChain.selector]);
        console2.log("    InvalidPoW", refusedBy[BitcoinHeaderRelayBase.InvalidPoW.selector]);
        console2.log("    InvalidTimestamp", refusedBy[BitcoinHeaderRelayBase.InvalidTimestamp.selector]);
        console2.log("    InvalidTarget", refusedBy[BitcoinHeaderRelayBase.InvalidTarget.selector]);
        console2.log("    UnknownEpoch", refusedBy[BitcoinHeaderRelayBase.UnknownEpoch.selector]);
        console2.log("    RecordOverflow", refusedBy[BitcoinHeaderRelayBase.RecordOverflow.selector]);
        console2.log("    a panic", refusedBy[bytes4(0x4e487b71)]);
        console2.log("  verifyBlock refusals: InvalidChainLength", verifyRefusedBy[BitcoinHeaderRelayBase.InvalidChainLength.selector]);
        console2.log("    InvalidHeaderChain", verifyRefusedBy[BitcoinHeaderRelayBase.InvalidHeaderChain.selector]);
        console2.log("    UnknownEpoch", verifyRefusedBy[BitcoinHeaderRelayBase.UnknownEpoch.selector]);
        console2.log("    InvalidPoW", verifyRefusedBy[BitcoinHeaderRelayBase.InvalidPoW.selector]);
        console2.log("    ChainNotAnchored", verifyRefusedBy[BitcoinHeaderRelayBase.ChainNotAnchored.selector]);
        console2.log("    a panic", verifyRefusedBy[bytes4(0x4e487b71)]);
    }
}

/// The deployed contracts, proof of work checked: a relay at the proof-of-work limit 0x207fffff (the limit is the relay's one
/// constructor-set immutable), headers really ground. Every block has the same work here, so a fork level with the tip is a
/// tie. One difficulty epoch (a retarget overflows above 2^233, in both relays alike).
contract RelayPackDiffMinedTest is Sequences {
    function _one(uint256 seed, uint256 ops, uint256 fullEvery) internal {
        vm.warp(uint256(TS0) + 600 + seed % 5000);
        vm.roll(24_000_000 + seed % 1000);
        uint256 into = 10 + (seed >> 16) % 900;
        _start(seed, true, EASY, 2016 * 400 + into, EASY_BITS, TS0 - uint32(600 * into), 1000 + (seed >> 32) % (1 << 90));
        _sequence(seed, ops, fullEvery);
    }

    function testFuzz_minedSequences(uint256 seed) public {
        _one(seed, 36, 8);
    }

    /// `RELAY_DIFF_SEQS` sequences (default 2) from fixed seeds, with the totals of what they did. Above a handful it needs
    /// `--gas-limit 9000000000000000000`. `RELAY_DIFF_FULL=1` compares every hash seen after every call.
    function test_minedSequencesCensus() public {
        uint256 count = vm.envOr("RELAY_DIFF_SEQS", uint256(2));
        uint256 fullEvery = vm.envOr("RELAY_DIFF_FULL", uint256(0)) != 0 ? 1 : 8;
        for (uint256 i; i < count; ++i) {
            // nothing a sequence leaves in memory is read again: give its memory back, or a long census runs out
            uint256 mark;
            assembly {
                mark := mload(0x40)
            }
            _one(uint256(keccak256(abi.encode("mined", i))), 40, fullEvery);
            assembly {
                mstore(0x40, mark)
            }
        }
        _report("mined sequences (deployed contracts, proof of work checked, one epoch)");
        if (count >= 50) {
            assertGt(nReorgs, 0);
            assertGt(nTies, 0);
            assertGt(nQuarantines, 0);
            assertGt(nVerifyOk, 0);
            assertGt(refusedBy[BitcoinHeaderRelayBase.InvalidChainLength.selector], 0);
            assertGt(refusedBy[BitcoinHeaderRelayBase.UnknownParent.selector], 0);
            assertGt(refusedBy[BitcoinHeaderRelayBase.InvalidHeaderChain.selector], 0);
            assertGt(refusedBy[BitcoinHeaderRelayBase.InvalidPoW.selector], 0);
            assertGt(refusedBy[BitcoinHeaderRelayBase.InvalidTimestamp.selector], 0);
            assertEq(refusedBy[BitcoinHeaderRelayBase.RecordOverflow.selector], 0);
        }
    }
}

/// Across a retarget. Proof of work is switched off in both relays (`_verifyPow` overridden empty, nothing else), so the test
/// can make headers at mainnet-sized targets; everything else runs as deployed. The checkpoint sits 2 to 10 blocks below a
/// retarget boundary, at one of several limits, targets and epoch lengths in time (on schedule, fast and slow enough to hit
/// both limits of the retarget), so branches that fork below the boundary cross it at different times and get different
/// targets, and fork choice above it is by unequal work.
contract RelayPackDiffRetargetTest is Sequences {
    /// The proof-of-work limit and the checkpoint's nBits.
    function _difficulty(uint256 seed) internal pure returns (uint256 limit, uint32 bits) {
        uint256 v = (seed >> 16) % 6;
        limit = v < 3 ? MAINNET_LIMIT : v < 5 ? uint256(0xffff) << 216 : uint256(0x7fffff) << 200;
        uint32 limitBits = v < 3 ? 0x1d00ffff : v < 5 ? 0x1e00ffff : 0x1c7fffff;
        uint256 w = (seed >> 24) % 4;
        if (w == 0) {
            bits = limitBits; // at the limit: a slow epoch is capped
        } else if (w == 1) {
            bits = 0x17021709; // mainnet's at block 981,000
        } else {
            // any canonical target between 2^160 and the limit
            uint32 exp = 22 + uint32((seed >> 32) % ((limitBits >> 24) - 22));
            bits = (exp << 24) | (0x010000 + uint32((seed >> 48) % 0x7effff));
        }
    }

    /// How long before the checkpoint its epoch began: near the two weeks it is meant to take, or short or long enough for
    /// the retarget to hit its limits (a quarter and four times), or exactly at them.
    function _span(uint256 seed) internal pure returns (uint32) {
        uint256 s = (seed >> 80) % 8;
        if (s < 4) return uint32(12 days + (seed >> 96) % 4 days);
        return s == 4 ? uint32(3 days) : s == 5 ? uint32(60 days) : s == 6 ? uint32(14 days / 4) : uint32(14 days * 4);
    }

    function _one(uint256 seed, uint256 ops, uint256 fullEvery) internal {
        vm.warp(uint256(TS0) + 600 + seed % 5000);
        vm.roll(24_000_000 + seed % 1000);
        (uint256 limit, uint32 bits) = _difficulty(seed);
        _start(seed, false, limit, 2016 * 401 - 2 - (seed >> 128) % 9, bits, TS0 - _span(seed), (1 << 96) + (seed >> 136) % (1 << 90));
        _sequence(seed, ops, fullEvery);
    }

    function testFuzz_retargetSequences(uint256 seed) public {
        _one(seed, 36, 8);
    }

    /// As `test_minedSequencesCensus`, across the boundary.
    function test_retargetSequencesCensus() public {
        uint256 count = vm.envOr("RELAY_DIFF_SEQS", uint256(2));
        uint256 fullEvery = vm.envOr("RELAY_DIFF_FULL", uint256(0)) != 0 ? 1 : 8;
        for (uint256 i; i < count; ++i) {
            uint256 mark;
            assembly {
                mark := mload(0x40)
            }
            _one(uint256(keccak256(abi.encode("retarget", i))), 40, fullEvery);
            assembly {
                mstore(0x40, mark)
            }
        }
        _report("retarget sequences (proof-of-work comparison off, mainnet-sized targets, across a boundary)");
        if (count >= 50) {
            assertGt(nBoundaryBlocks, count, "more than one boundary block a sequence: branches crossed apart");
            assertGt(nBoundaryReorgs, 0);
            assertGt(nSplitTargets, 0);
            assertGt(nQuarantines, 0);
            assertGt(refusedBy[BitcoinHeaderRelayBase.InvalidPoW.selector], 0);
            assertEq(refusedBy[BitcoinHeaderRelayBase.RecordOverflow.selector], 0);
        }
    }
}

/// Real Bitcoin mainnet headers through both relays as deployed, from the pinned checkpoint (block 981,000) across the real
/// retarget at 981,792 to 981,811: the committed fixtures, proof of work checked, no difficulty lowered.
contract RelayPackDiffRealTest is Pair {
    using Bytes80 for bytes;

    uint256 constant CP = 981_000;
    bytes headers; // 981,001 .. 981,811
    uint256 count;
    bytes args;
    bytes32 cpHash;
    bytes32[] hashes;
    uint256 nVerifyOk;
    uint256 nVerifyRefused;

    function setUp() public {
        DeployHeaderRelay script = new DeployHeaderRelay();
        bytes memory epoch = vm.parseBytes(vm.readFile("./test/fixtures/relay-epoch-headers-981000.hex"));
        headers = vm.parseBytes(vm.readFile("./test/fixtures/relay-headers-981001-981811.hex"));
        count = headers.length / 80;
        assertEq(count, 811);
        (BitcoinHeaderRelayBase.Checkpoint memory c, bytes32[] memory h, uint32[] memory t) = script.checkpointFrom(epoch, CP, RelayPinned.WORK);
        args = abi.encode(script.MAINNET_MAX_TARGET(), c, h, t);
        cpHash = c.hash;
        cpH = CP;
        hashes.push(c.hash);
        for (uint256 i; i < 10; ++i) {
            hashes.push(h[i]);
        }
        bytes memory all = headers;
        for (uint256 i; i < count; ++i) {
            hashes.push(all.at(i).hash());
        }
    }

    function _vb(bytes memory run, uint256 height, uint256 confirmations) internal {
        (bool ok,) = _v(abi.encodeCall(IRelay.verifyBlock, (run, height, confirmations)));
        if (ok) ++nVerifyOk;
        else ++nVerifyRefused;
    }

    /// `verifyBlock` over the real headers that end `back` below header `upTo` (the newest sent), good and wrong.
    function _realRuns(bytes memory all, uint256 upTo, uint256 r) internal {
        uint256 back = r % 9;
        if (upTo < back + 8) return;
        uint256 end = upTo - back;
        uint256 len = 1 + (r >> 8) % 7;
        bytes memory run = all.slice(end + 1 - len, len);
        uint256 first = CP + 1 + end + 1 - len;
        _vb(run, first, len - 1);
        _vb(run, first, (r >> 16) % (len + 1));
        _vb(run, first + 1, 0);
        _vb(run, first - 1, 0);
        if (end + 1 < count) _vb(bytes.concat(run, all.at(end + 1)), first, len); // one the relay may not hold yet
        run[72] = bytes1(uint8(run[72]) ^ 1);
        _vb(run, first, 0);
    }

    function _everything(uint256 r) internal {
        _globals(true, r);
        for (uint256 i; i < hashes.length; ++i) {
            _hash(hashes[i], uint256(keccak256(abi.encode(r, i))));
        }
        _hash(bytes32(0), r);
        _hash(keccak256("nowhere"), r);
    }

    /// Headers `from` to `to` one a call, each a minute after its own time, as a prompt feeder sends them, on a pair that
    /// took the headers before `from` in one call at deployment.
    function _oneAtATime(uint256 from, uint256 to) internal {
        bytes memory all = headers;
        windows = true;
        uint256 t0 = (from == 0 ? RelayPinned.TIMESTAMP : uint256(all.at(from - 1).le32(68))) + 60;
        vm.warp(t0);
        vm.roll(24_000_000);
        assertTrue(_deploy(type(UnpackedX).creationCode, type(PackedX).creationCode, args));
        _constants();
        if (from != 0) {
            (bool ok0,) = _send(abi.encodeCall(IRelay.advanceTip, (all.slice(0, from))));
            assertTrue(ok0);
        }
        _globals(true, from);
        for (uint256 i = from; i < to; ++i) {
            bytes memory h = all.at(i);
            uint256 arrive = uint256(h.le32(68)) + 60;
            if (arrive <= block.timestamp) arrive = block.timestamp + 1;
            vm.warp(arrive);
            vm.roll(24_000_000 + (arrive - t0) / 12);
            (bool ok,) = _send(abi.encodeCall(IRelay.advanceTip, (h)));
            assertTrue(ok, "a real header was refused");
            uint256 r = uint256(keccak256(abi.encode("one", i)));
            _globals(false, r);
            _hash(hashes[11 + i], r);
            _hash(hashes[r % (11 + i)], r >> 16);
            _hash(hashes[11 + (r >> 24) % count], r >> 32); // often one not sent yet
            _realRuns(all, i, r >> 40);
        }
        _everything(to);
        assertEq(IRelay(n).tipHeight(), CP + to);
        assertEq(IRelay(n).tip(), hashes[10 + to]);
        console2.log("real headers one a call, from and to", from, to);
        console2.log("  calls alike", nSends, "views alike", nViews);
        console2.log("  verifyBlock accepted", nVerifyOk, "refused", nVerifyRefused);
    }

    function test_realHeadersOneAtATime_first() public {
        _oneAtATime(0, 280);
    }

    function test_realHeadersOneAtATime_middle() public {
        _oneAtATime(280, 560);
    }

    /// Across the retarget at 981,792 (header 791).
    function test_realHeadersOneAtATime_acrossTheRetarget() public {
        _oneAtATime(560, 811);
        assertTrue(IRelay(n).blockTarget(hashes[11 + 791]) != IRelay(n).blockTarget(hashes[11 + 790]), "the retarget at 981,792");
        assertEq(IRelay(n).epochStartTs(hashes[11 + 791]), IRelay(n).blockTimestamp(hashes[11 + 791]));
    }

    /// The contracts exactly as deployed (no windows), in batches whose sizes `seed` picks, with headers the relay already
    /// holds sent again, alone and ahead of new ones, and damaged real headers.
    function _batches(uint256 seed) internal {
        bytes memory all = headers;
        windows = false;
        vm.warp(RelayPinned.TIMESTAMP + 14 days + seed % 100000);
        vm.roll(24_000_000 + seed % 5000);
        assertTrue(_deploy(type(UnpackedRelay).creationCode, type(BitcoinHeaderRelay).creationCode, args));
        _constants();
        uint256 done;
        for (uint256 k; done < count; ++k) {
            uint256 r = uint256(keccak256(abi.encode(seed, k)));
            if (r % 4 == 0) {
                vm.warp(block.timestamp + (r >> 8) % 20000);
                vm.roll(block.number + (r >> 24) % 1500);
            }
            uint256 from = done;
            uint256 kind = (r >> 40) % 8;
            if (kind < 2 && done != 0) from = done - 1 - (r >> 48) % (done < 30 ? done : 30); // overlap with what is held
            uint256 len = 1 + (r >> 64) % 90;
            if (from + len > count) len = count - from;
            bytes memory batch = all.slice(from, len);
            if (kind == 2) batch[80 * (len - 1) + 76] = bytes1(uint8(batch[80 * (len - 1) + 76]) ^ 1); // last nonce: no proof of work
            if (kind == 3) batch[72] = bytes1(uint8(batch[72]) ^ 1); // first nBits
            if (kind == 4 && len > 1) batch = bytes.concat(all.slice(from + 1, len - 1), all.at(from)); // out of order
            if (kind == 5) batch = bytes.concat(batch, bytes1(0x01));
            (bool ok,) = _send(abi.encodeCall(IRelay.advanceTip, (batch)));
            if (ok && from + len > done) done = from + len;
            _globals(false, r);
            _hash(hashes[10 + done], r);
            _hash(hashes[11 + from], r >> 8);
            _hash(hashes[r % hashes.length], r >> 16);
            if (done != 0) _realRuns(all, done - 1, r >> 96);
        }
        _everything(seed);
        assertEq(IRelay(n).tipHeight(), 981_811);
    }

    /// forge-config: default.fuzz.runs = 12
    function testFuzz_realHeadersInBatches(uint256 seed) public {
        _batches(seed);
    }

    function test_realHeadersInBatches() public {
        _batches(7);
        console2.log("real headers in batches, contracts as deployed: calls alike", nSends, "views alike", nViews);
        console2.log("  verifyBlock accepted", nVerifyOk, "refused", nVerifyRefused);
    }
}

/// Two full difficulty epochs, proof-of-work comparison off: a block that opens an epoch records its own time as the epoch's
/// start, and its branch's next retarget, 2016 blocks later, reads it. Two branches fork below the first boundary, cross both
/// boundaries at different times, and take the tip from each other.
contract RelayPackDiffTwoEpochsTest is Sequences {
    bytes32[] all;

    struct Head {
        bytes32 hash;
        uint256 height;
        uint32 ts;
        uint32 bits;
        uint32 epochStart;
    }

    function _grow(Head memory at, uint256 blocks, uint32 step, bytes32 salt) internal returns (Head memory) {
        uint256 done;
        while (done < blocks) {
            uint256 m = blocks - done > 60 ? 60 : blocks - done;
            bytes memory batch;
            for (uint256 i; i < m; ++i) {
                ++at.height;
                if (at.height % 2016 == 0) {
                    at.bits = IWindows(o).x_targetToCompact(IWindows(o).x_retarget(IWindows(o).x_bitsToTarget(at.bits), at.epochStart, at.ts));
                    at.epochStart = at.ts + step;
                }
                at.ts += step;
                bytes memory h = abi.encodePacked(Bytes80.le(2), at.hash, keccak256(abi.encode(salt, at.height)), Bytes80.le(at.ts), Bytes80.le(at.bits), Bytes80.le(0));
                at.hash = Bytes80.hash(h);
                all.push(at.hash);
                batch = bytes.concat(batch, h);
            }
            vm.roll(block.number + 1);
            (bool ok,) = _send(abi.encodeCall(IRelay.advanceTip, (batch)));
            assertTrue(ok, "a batch was refused");
            done += m;
            _globals(false, done);
            _hash(at.hash, done);
            _hash(all[uint256(keccak256(abi.encode(salt, done))) % all.length], done);
        }
        return at;
    }

    /// forge test --gas-limit 9000000000000000000 --match-contract RelayPackDiffTwoEpochsTest -vv
    function test_twoBranchesAcrossTwoRetargets() public {
        if (gasleft() < 1e12) vm.skip(true, "needs --gas-limit 9000000000000000000 (some 8,200 headers through two relays)");
        vm.warp(uint256(TS0) + 60 days);
        vm.roll(24_000_000);
        uint256 e = 2016 * 400;
        _start(1, false, MAINNET_LIMIT, e + 2011, 0x17021709, TS0 - uint32(13 days), 1 << 96);
        Head memory a = Head(anchor, e + 2011, TS0, 0x17021709, TS0 - uint32(13 days));
        // two blocks both branches share, below the first boundary
        a = _grow(a, 2, 600, "a");
        Head memory b = Head(a.hash, a.height, a.ts, a.bits, a.epochStart);
        // branch a: ten-minute blocks; branch b: a little faster, so each retarget makes it harder than a
        a = _grow(a, 3 + 2016 + 8, 600, "a");
        b = _grow(b, 3 + 2016 + 9, 540, "b");
        bytes32 a1 = IRelay(o).ancestorAt(a.hash, e + 2016);
        bytes32 b1 = IRelay(o).ancestorAt(b.hash, e + 2016);
        bytes32 a2 = IRelay(o).ancestorAt(a.hash, e + 4032);
        bytes32 b2 = IRelay(o).ancestorAt(b.hash, e + 4032);
        assertTrue(a1 != b1 && a2 != b2, "each branch has its own boundary blocks");
        assertTrue(IRelay(o).blockTarget(a1) != IRelay(o).blockTarget(b1), "first retarget differs by branch");
        assertTrue(IRelay(o).epochStartTs(a2) != IRelay(o).epochStartTs(b2), "each branch's second epoch starts at its own time");
        assertTrue(IRelay(o).blockTarget(a2) != IRelay(o).blockTarget(b2), "second retarget differs by branch");
        // the tip changes hands a few times, each a reorg across both boundaries
        uint256 swaps;
        for (uint256 k; k < 12 && swaps < 4; ++k) {
            bytes32 t = IRelay(o).tip();
            if (t == a.hash) b = _grow(b, 7, 540, "b");
            else a = _grow(a, 7, 600, "a");
            if (IRelay(o).tip() != t) ++swaps;
        }
        assertGe(swaps, 3, "the tip changed branch");
        _globals(true, 0);
        for (uint256 i; i < all.length; ++i) {
            _hash(all[i], uint256(keccak256(abi.encode(i))));
        }
        _all(0);
        console2.log("two epochs: headers through each relay", all.length, "tip changes of branch", swaps);
        console2.log("  calls alike", nSends, "views alike", nViews);
    }
}

/// The constructor: each refusal and each accepted shape, on both.
contract RelayPackDiffConstructorTest is Pair {
    uint32 constant TS0 = 1_790_000_000;
    uint256 constant LIMIT = uint256(0xffff) << 208;
    uint256 constant E = 2016 * 400;

    struct In {
        uint256 limit;
        UnpackedRelayBase.Checkpoint c;
        bytes32[] h;
        uint32[] t;
    }

    function _good() internal pure returns (In memory x) {
        x.limit = LIMIT;
        x.c = UnpackedRelayBase.Checkpoint(E, uint256(0x021709) << 160, TS0 - 5000, keccak256("anchor"), E + 20, 1 << 96, TS0);
        x.h = new bytes32[](10);
        x.t = new uint32[](10);
        for (uint256 i; i < 10; ++i) {
            x.h[i] = keccak256(abi.encode("ancestor", i));
            x.t[i] = uint32(TS0 - 600 * (i + 1));
        }
    }

    function _try(In memory x, bool sealed_) internal returns (bool ok) {
        bytes memory args = abi.encode(x.limit, x.c, x.h, x.t);
        windows = sealed_;
        ok = sealed_
            ? _deploy(type(UnpackedX).creationCode, type(PackedX).creationCode, args)
            : _deploy(type(UnpackedRelay).creationCode, type(BitcoinHeaderRelay).creationCode, args);
        if (!ok) return false;
        cpH = x.c.height;
        _constants();
        _globals(true, 0);
        _hash(x.c.hash, 1);
        for (uint256 i; i < x.h.length; ++i) {
            _hash(x.h[i], i);
        }
        _hash(bytes32(0), 2);
        _hash(keccak256("nowhere"), 3);
    }

    function _both(In memory x) internal returns (bool ok) {
        ok = _try(x, true);
        assertEq(_try(x, false), ok);
    }

    function test_constructorRefusalsAndShapes() public {
        vm.warp(uint256(TS0) + 600);
        vm.roll(24_000_000);
        uint256 accepted;
        uint256 refused;
        In memory x = _good();
        assertTrue(_both(x));
        ++accepted;
        for (uint256 k; k < 30; ++k) {
            x = _good();
            bool want;
            if (k == 0) x.limit = 0;
            else if (k == 1) x.c.epochStart = E + 1;
            else if (k == 2) x.c.target = 0;
            else if (k == 3) x.c.target = LIMIT + 1;
            else if (k == 4) x.c.target = (uint256(0x021709) << 160) + 1; // does not survive its own nBits
            else if (k == 5) x.c.target = uint256(0x80ffff) << 184; // nor this: the encoding drops its low byte
            else if (k == 6) x.c.hash = bytes32(0);
            else if (k == 7) x.c.work = 0;
            else if (k == 8) (x.c.epochStart, x.c.height) = (0, 0);
            else if (k == 9) x.c.height = E - 1;
            else if (k == 10) x.c.height = E + 2015;
            else if (k == 11) x.c.epochStartTimestamp = 0;
            else if (k == 12) x.c.epochStartTimestamp = uint256(type(uint32).max) + 1;
            else if (k == 13) x.c.timestamp = uint32(x.c.epochStartTimestamp - 1);
            else if (k == 14) x.c.height = E; // opens its epoch with another time than the epoch's start
            else if (k == 15) x.h = new bytes32[](9);
            else if (k == 16) x.t = new uint32[](11);
            else if (k == 17) x.h[3] = bytes32(0);
            else if (k == 18) x.h[9] = x.c.hash;
            else if (k == 19) x.t[0] = 0;
            else if (k == 20) x.limit = type(uint256).max; // the decode of an nBits above exponent 32 is never reached at this target
            else if (k == 21) (x.limit, x.c.target) = (type(uint256).max, uint256(0x00ffff) << 240); // exponent 33: InvalidPoW
            else want = true;
            if (k == 20) want = true;
            if (k == 22) (x.c.height, x.c.timestamp) = (E, uint32(x.c.epochStartTimestamp)); // opens its epoch
            if (k == 23) x.c.height = E + 2014; // the last height a checkpoint may have
            if (k == 24) (x.h[4], x.t[4]) = (x.h[2], 77); // an ancestor twice: the later time stays
            if (k == 25) x.c.target = LIMIT;
            if (k == 26) (x.limit, x.c.target) = (uint256(0x7fffff) << 232, uint256(0x7fffff) << 232);
            if (k == 27) x.c.work = type(uint128).max; // the most work a record holds
            if (k == 28) (x.c.epochStart, x.c.height) = (2016 * 2130440, type(uint32).max); // the highest height a record holds
            if (k == 29) (x.limit, x.c.target) = (1, 1);
            bool ok = _both(x);
            assertEq(ok, want, vm.toString(k));
            if (ok) ++accepted;
            else ++refused;
        }
        console2.log("constructor shapes: accepted alike", accepted, "refused alike", refused);
        console2.log("  views alike", nViews);
    }

    /// Any checkpoint whose work and height fit a record: both constructors accept or refuse it alike, and agree on every view.
    function testFuzz_constructor(uint256 seed) public {
        vm.warp(uint256(TS0) + 600);
        In memory x = _good();
        uint256 r = seed;
        if (r % 3 == 0) x.limit = uint256(keccak256(abi.encode(r, 1))) >> (r >> 8) % 250;
        r >>= 16;
        if (r % 3 != 0) {
            uint32 bits = (uint32(1 + (r >> 8) % 33) << 24) | uint32((r >> 16) % 0x800000);
            uint256 exp = bits >> 24;
            uint256 m = bits & 0x7fffff;
            x.c.target = exp <= 3 ? m >> (8 * (3 - exp)) : m << (8 * (exp - 3));
        } else if (r % 2 == 0) {
            x.c.target = uint256(keccak256(abi.encode(r, 2))) >> (r >> 8) % 256;
        }
        r >>= 48;
        x.c.epochStart = r % 4 == 0 ? r >> 8 & 0xffffffff : 2016 * ((r >> 8) % 2130441);
        r >>= 48;
        x.c.height = r % 8 == 0 ? (r >> 8) % (1 << 32) : x.c.epochStart + (r >> 8) % 2020;
        if (x.c.height > type(uint32).max) x.c.height = type(uint32).max;
        r >>= 48;
        x.c.work = r % 16 == 0 ? 0 : (uint256(keccak256(abi.encode(r, 3))) >> (128 + (r >> 8) % 128));
        x.c.timestamp = uint32(r >> 40);
        x.c.epochStartTimestamp = r % 5 == 0 || x.c.timestamp < 3_000_000 ? r >> 30 : uint256(x.c.timestamp) - (r >> 80) % 3_000_000;
        if (r % 7 == 0) x.c.hash = bytes32(0);
        if (r % 11 == 0) x.h[(r >> 8) % 10] = r % 2 == 0 ? bytes32(0) : x.c.hash;
        if (r % 13 == 0) x.t[(r >> 8) % 10] = 0;
        _both(x);
    }
}

/// Any target a header can carry, under any limit, across a boundary, with the proof-of-work comparison off: a checkpoint two
/// blocks below a boundary, then the last block of its epoch, the block that retargets and one above it. Both relays must
/// answer alike, with the one exception that is the limit of the packed record: where the packed relay refuses a header with
/// `RecordOverflow`, the relay before the change took it and holds a cumulative work of 2^128 or more for it. (A target below
/// 2^128 is such a case from its first block: one block at it is more than 2^128 work.)
contract RelayPackDiffAnyTargetTest is Pair {
    uint32 constant TS0 = 1_790_000_000;
    uint256 constant E = 2016 * 300;

    struct Case {
        uint256 target;
        uint256 limit;
        uint32 epochTs;
        uint32 canon;
        bytes32 cp;
    }

    bytes32[] internal known;
    uint256 internal nCases;
    uint256 internal nStored;
    uint256 internal nOverflow;
    uint256 internal nRetargets;
    uint256 internal nRetargetRefused;
    uint256 internal nCapped;
    uint256 internal nVerified;
    mapping(bytes4 => uint256) internal refusedBy;
    mapping(bytes4 => uint256) internal retargetRefusedBy;

    /// nBits to target, written apart from both relays.
    function _decode(uint32 bits) internal pure returns (uint256) {
        uint256 exp = bits >> 24;
        uint256 m = bits & 0x7fffff;
        return exp <= 3 ? m >> (8 * (3 - exp)) : m << (8 * (exp - 3));
    }

    function _header(bytes32 prev, uint32 ts, uint32 bits, uint256 salt) internal pure returns (bytes memory) {
        return abi.encodePacked(
            bytes4(0x00000020), prev, keccak256(abi.encode("root", salt)), Bytes80.le(ts), Bytes80.le(bits), bytes4(uint32(salt))
        );
    }

    function _views(uint256 r) internal {
        _globals(true, r);
        for (uint256 i; i < known.length; ++i) {
            _hash(known[i], r);
        }
    }

    /// One header to both. True if both stored it; false if both refused it alike, or the packed one alone for overflow.
    function _advance(bytes memory header) internal returns (bool) {
        bytes32 hash = Bytes80.hash(header);
        bytes memory data = abi.encodeCall(IRelay.advanceTip, (header));
        (bool okO, bytes memory retO) = o.call(data);
        Vm.Log[] memory lo = vm.getRecordedLogs();
        (bool okN, bytes memory retN) = n.call(data);
        Vm.Log[] memory ln = vm.getRecordedLogs();
        if (!okN && _sel(retN) == BitcoinHeaderRelayBase.RecordOverflow.selector) {
            assertEq(retN.length, 4);
            assertTrue(okO, "the packed relay refused for overflow a header the relay before the change refused too");
            assertGe(IRelay(o).blockWork(hash), uint256(1) << 128, "refused for overflow with less than 2^128 work");
            ++nOverflow;
            return false;
        }
        assertEq(okO, okN, "one relay accepted the header, the other refused it");
        assertEq(retO, retN, "return or revert bytes differ");
        _sameLogs(lo, ln);
        ++nSends;
        if (!okO) {
            ++refusedBy[_sel(retO)];
            return false;
        }
        ++nStored;
        known.push(hash);
        _views(uint256(hash));
        (bool v,) = _v(abi.encodeCall(IRelay.verifyBlock, (header, IRelay(o).blockHeight(hash), 0)));
        if (v) ++nVerified;
        return true;
    }

    function _span(uint256 s) internal pure returns (uint32) {
        uint256 k = s % 6;
        if (k == 0) return 14 days - 600;
        if (k == 1) return 14 days / 4 - 600;
        if (k == 2) return 14 days * 4 - 600;
        if (k == 3) return 1 days;
        if (k == 4) return 100 days;
        return uint32(10 days + (s >> 8) % 8 days);
    }

    /// The pair on a checkpoint at the block before an epoch's last, at any target a header's nBits can decode to.
    function _open(uint256 seed) internal returns (Case memory c) {
        vm.warp(uint256(TS0) + 7000);
        vm.roll(24_000_000 + seed % 1000);
        uint32 exp = (seed >> 232) % 4 == 0 ? 29 + uint32(seed % 4) : 1 + uint32(seed % 32);
        uint32 mant = 1 + uint32((seed >> 8) % 0x7fffff);
        if (exp < 3) mant |= uint32(1) << (8 * (3 - exp));
        c.target = _decode((exp << 24) | mant);
        uint256 r = uint256(keccak256(abi.encode(seed, "limit")));
        uint256 kind = (seed >> 40) % 4;
        c.limit = kind == 0
            ? c.target
            : kind == 1 ? c.target + r % (c.target / 2 + 2) : kind == 2 ? c.target + r % (type(uint256).max - c.target) : type(uint256).max;
        c.epochTs = TS0 - _span(seed >> 48);
        c.cp = keccak256(abi.encode("checkpoint", seed));
        uint256 w = uint256(keccak256(abi.encode(seed, "work")));
        // a work anywhere below 2^128, a quarter of the time within a thousand of it
        uint256 work = w % 4 == 0 ? type(uint128).max - (w >> 8) % 1000 : 1 + (w >> 16) % (uint256(1) << (1 + (w >> 8) % 127));
        bytes32[] memory h = new bytes32[](10);
        uint32[] memory t = new uint32[](10);
        for (uint256 i; i < 10; ++i) {
            h[i] = keccak256(abi.encode("ancestor", seed, i));
            t[i] = uint32(TS0 - 600 * (i + 1));
        }
        bool up = _deploy(
            type(UnpackedUnminedX).creationCode,
            type(PackedUnminedX).creationCode,
            abi.encode(c.limit, UnpackedRelayBase.Checkpoint(E, c.target, c.epochTs, c.cp, E + 2014, work, TS0), h, t)
        );
        assertTrue(up, "both take a checkpoint whose target is a decoded nBits under the limit");
        windows = true;
        cpH = E + 2014;
        delete known;
        known.push(c.cp);
        known.push(h[0]);
        known.push(h[9]);
        known.push(bytes32(0));
        known.push(keccak256(abi.encode("unknown", seed)));
        _constants();
        _views(seed);
        (, bytes memory enc) = _v(abi.encodeCall(IWindows.x_targetToCompact, (c.target)));
        c.canon = abi.decode(enc, (uint32));
        assertEq(_decode(c.canon), c.target, "the checkpoint's target is the decoding of its own encoding");
    }

    function _case(uint256 seed) internal {
        ++nCases;
        Case memory c = _open(seed);
        // the last block of the epoch, at the checkpoint's target
        bytes memory h1 = _header(c.cp, TS0 + 600, c.canon, seed);
        if (!_advance(h1)) return;
        // the retarget as each relay computes it: the same result, or the same refusal
        (bool ok, bytes memory ret) =
            _v(abi.encodeCall(IWindows.x_retarget, (c.target, uint256(c.epochTs), uint256(TS0) + 600)));
        uint256 t2;
        uint32 next = c.canon;
        if (ok) {
            t2 = abi.decode(ret, (uint256));
            (, bytes memory enc) = _v(abi.encodeCall(IWindows.x_targetToCompact, (t2)));
            next = abi.decode(enc, (uint32));
            assertEq(_decode(next), t2, "a retarget result is the decoding of its own encoding");
            assertLe(t2, c.limit);
            if (t2 < c.target * 4 && uint256(TS0) + 600 - c.epochTs >= 14 days * 4) ++nCapped;
            // the old nBits on the block that retargets
            if (next != c.canon) assertFalse(_advance(_header(Bytes80.hash(h1), TS0 + 1200, c.canon, seed ^ 1)));
        } else {
            ++nRetargetRefused;
            ++retargetRefusedBy[_sel(ret)];
        }
        bytes memory h2 = _header(Bytes80.hash(h1), TS0 + 1200, next, seed ^ 2);
        if (!_advance(h2)) return;
        assertTrue(ok, "a block was stored on a retarget that reverts");
        ++nRetargets;
        assertEq(IRelay(n).blockTarget(Bytes80.hash(h2)), t2, "the packed relay holds the retargeted target");
        assertEq(IRelay(n).epochStartTs(Bytes80.hash(h2)), TS0 + 1200);
        // one more, at the new target
        _advance(_header(Bytes80.hash(h2), TS0 + 1800, next, seed ^ 3));
    }

    function testFuzz_anyTargetUnderAnyLimit(uint256 seed) public {
        _case(seed);
    }

    /// The same over a fixed list of cases (ten times RELAY_DIFF_SEQS), printing what they did.
    function test_anyTargetCensus() public {
        uint256 count = 10 * vm.envOr("RELAY_DIFF_SEQS", uint256(2));
        for (uint256 i; i < count; ++i) {
            uint256 mark;
            assembly {
                mark := mload(0x40)
            }
            _case(uint256(keccak256(abi.encode("any target", i))));
            assembly {
                mstore(0x40, mark)
            }
        }
        console2.log("any target under any limit (proof-of-work comparison off, a checkpoint two blocks below a boundary)");
        console2.log("  cases", nCases);
        console2.log("  constructors and headers answered alike", nSends, "headers stored alike", nStored);
        console2.log("  view calls answered alike", nViews, "of them verifyBlock accepted", nVerified);
        console2.log("  blocks stored at the boundary alike", nRetargets, "of them with the rise cut by the limit", nCapped);
        console2.log("  the retarget itself reverting alike", nRetargetRefused);
        console2.log("    a panic (old target times elapsed time passes 2^256)", retargetRefusedBy[0x4e487b71]);
        console2.log("    InvalidPoW (a result of 2^255 or more)", retargetRefusedBy[BitcoinHeaderRelayBase.InvalidPoW.selector]);
        console2.log("    InvalidTarget", retargetRefusedBy[BitcoinHeaderRelayBase.InvalidTarget.selector]);
        console2.log("  headers refused alike: InvalidPoW", refusedBy[BitcoinHeaderRelayBase.InvalidPoW.selector]);
        console2.log("    InvalidTarget", refusedBy[BitcoinHeaderRelayBase.InvalidTarget.selector]);
        console2.log("    a panic", refusedBy[0x4e487b71]);
        console2.log("  packed alone refused, RecordOverflow, the work before the change at 2^128 or more", nOverflow);
        if (count >= 500) {
            assertGt(nOverflow, 0);
            assertGt(nRetargets, count / 10);
            assertGt(nVerified, 0);
        }
    }
}

/// Proof of work checked, across a boundary, forked: the relays as deployed (nothing overridden) under a higher proof-of-work
/// limit, which is a constructor argument, with every header ground in the test (some eleven million hashes). Two branches end
/// the epoch at different times, so each retargets to its own target. The tip moves from one branch to the other and back,
/// each a reorg across the boundary, the first after the fed time ran out. `verifyBlock` takes runs of the canonical branch,
/// across the boundary too, and refuses the other branch's.
///
/// forge test --gas-limit 9000000000000000000 --match-contract RelayPackDiffMinedBoundaryTest -vv
contract RelayPackDiffMinedBoundaryTest is Pair {
    uint32 constant TS0 = 1_790_000_000;
    uint256 constant E = 2016 * 400;
    /// The checkpoint's nBits: a hash in about 420,000 meets it, and its target times the longer branch's epoch time stays
    /// below 2^256.
    uint32 constant BITS = 0x1e280000;
    /// Branch a ends the epoch 311,040 seconds after this and branch b 362,880 seconds after: both inside the retarget's
    /// limits (302,400 to 4,838,400), so the two results differ.
    uint32 constant EPOCH_TS = TS0 - 309_840;

    bytes32[] internal known;
    mapping(bytes32 => bytes) internal header;
    mapping(bytes32 => bytes32) internal hashOf;
    uint256 internal ground;
    uint256 internal nVerified;
    uint256 internal nUnanchored;
    uint32 internal bitsA;
    uint32 internal bitsB;

    function _targetOfBits(uint32 bits) internal pure returns (uint256) {
        return uint256(bits & 0x7fffff) << (8 * ((bits >> 24) - 3));
    }

    function _keep(bytes32 label, bytes memory h) internal {
        bytes32 hash = Bytes80.hash(h);
        header[label] = h;
        hashOf[label] = hash;
        known.push(hash);
    }

    /// A header on `prev`, not ground.
    function _raw(bytes32 label, bytes32 prev, uint32 ts, uint32 bits) internal returns (bytes memory h) {
        h = abi.encodePacked(Bytes80.le(0x20000000), prev, keccak256(abi.encode(label)), Bytes80.le(ts), Bytes80.le(bits), bytes4(0));
        _keep(label, h);
    }

    /// A header on `prev` whose hash meets the target of `bits`.
    function _mine(bytes32 label, bytes32 prev, uint32 ts, uint32 bits) internal returns (bytes memory h) {
        h = abi.encodePacked(Bytes80.le(0x20000000), prev, keccak256(abi.encode(label)), Bytes80.le(ts), Bytes80.le(bits), bytes4(0));
        uint256 target = _targetOfBits(bits);
        uint256 tries;
        assembly ("memory-safe") {
            let p := add(h, 32)
            // the nonce is the last four of the header's bytes 48..79
            let word := and(mload(add(p, 48)), not(0xffffffff))
            let out := mload(0x40)
            for {} 1 { tries := add(tries, 1) } {
                mstore(add(p, 48), or(word, tries))
                if iszero(staticcall(gas(), 2, p, 80, out, 32)) { revert(0, 0) }
                if iszero(staticcall(gas(), 2, out, 32, out, 32)) { revert(0, 0) }
                let d := mload(out)
                // a hash under these targets ends in two zero bytes; only then is it read whole, as a little-endian number
                if iszero(and(d, 0xffff)) {
                    let r := 0
                    for { let k := 0 } lt(k, 32) { k := add(k, 1) } { r := or(r, shl(mul(8, k), byte(k, d))) }
                    if iszero(gt(r, target)) { break }
                }
            }
        }
        ground += tries + 1;
        require(Bytes80.asNumber(Bytes80.hash(h)) <= target, "the ground header misses its target");
        _keep(label, h);
    }

    function _views(uint256 r) internal {
        _globals(true, r);
        for (uint256 i; i < known.length; ++i) {
            _hash(known[i], r);
        }
    }

    function _advance(bytes memory headers, bool stored) internal returns (bytes4) {
        vm.roll(block.number + 1);
        (bool ok, bytes memory ret) = _send(abi.encodeCall(IRelay.advanceTip, (headers)));
        assertEq(ok, stored, stored ? "a ground header was refused" : "a bad header was stored");
        _views(uint256(keccak256(headers)));
        return _sel(ret);
    }

    function _verify(bytes memory run, uint256 height, uint256 confirmations, bool anchored) internal {
        (bool ok, bytes memory ret) = _v(abi.encodeCall(IRelay.verifyBlock, (run, height, confirmations)));
        if (anchored) {
            assertTrue(ok, "a canonical run was refused");
            ++nVerified;
        } else {
            assertEq(_sel(ret), BitcoinHeaderRelayBase.ChainNotAnchored.selector, "a run off the canonical chain");
            ++nUnanchored;
        }
    }

    /// The nBits of the block after an epoch that ended at `lastTs`, as both relays compute it.
    function _next(uint32 lastTs) internal returns (uint32) {
        (bool ok, bytes memory r) =
            _v(abi.encodeCall(IWindows.x_retarget, (_targetOfBits(BITS), uint256(EPOCH_TS), uint256(lastTs))));
        assertTrue(ok);
        (, r) = _v(abi.encodeCall(IWindows.x_targetToCompact, (abi.decode(r, (uint256)))));
        return abi.decode(r, (uint32));
    }

    function _open() internal {
        vm.warp(uint256(TS0) + 60_000);
        vm.roll(24_000_000);
        bytes32[] memory h = new bytes32[](10);
        uint32[] memory t = new uint32[](10);
        for (uint256 i; i < 10; ++i) {
            h[i] = keccak256(abi.encode("ancestor", i));
            t[i] = uint32(TS0 - 600 * (i + 1));
        }
        uint256 target = _targetOfBits(BITS);
        bytes32 anchor = keccak256("anchor");
        bool up = _deploy(
            type(UnpackedX).creationCode,
            type(PackedX).creationCode,
            abi.encode(target, UnpackedRelayBase.Checkpoint(E, target, EPOCH_TS, anchor, E + 2013, 1 << 40, TS0), h, t)
        );
        assertTrue(up);
        windows = true;
        cpH = E + 2013;
        hashOf["anchor"] = anchor;
        known.push(anchor);
        known.push(h[0]);
        known.push(h[9]);
        known.push(bytes32(0));
        known.push(keccak256("never"));
        _constants();
        _views(0);
    }

    /// Branch a: the epoch's last two blocks, the block that retargets and one above it.
    function _branchA() internal {
        bytes memory a1 = _mine("a1", hashOf["anchor"], TS0 + 600, BITS);
        bytes memory a2 = _mine("a2", hashOf["a1"], TS0 + 1200, BITS);
        _advance(bytes.concat(a1, a2), true);
        bitsA = _next(TS0 + 1200);
        assertTrue(bitsA != BITS);
        // the old nBits on the block that retargets, ground to the old target
        bytes4 err = _advance(_mine("a3 at the old nBits", hashOf["a2"], TS0 + 1800, BITS), false);
        assertEq(err, BitcoinHeaderRelayBase.InvalidPoW.selector);
        // the new nBits without the work
        err = _advance(_raw("a3 not ground", hashOf["a2"], TS0 + 1800, bitsA), false);
        assertEq(err, BitcoinHeaderRelayBase.InvalidPoW.selector);
        _advance(_mine("a3", hashOf["a2"], TS0 + 1800, bitsA), true);
        _advance(_mine("a4", hashOf["a3"], TS0 + 2400, bitsA), true);
        assertEq(IRelay(n).tip(), hashOf["a4"]);
        _verify(bytes.concat(header["a2"], header["a3"], header["a4"]), E + 2015, 2, true);
    }

    /// Branch b: another last block of the epoch, later, then three blocks at its own target. The first two leave the tip
    /// on branch a.
    function _branchB() internal {
        bytes memory b2 = _mine("b2", hashOf["a1"], TS0 + 53_040, BITS);
        bitsB = _next(TS0 + 53_040);
        assertTrue(bitsB != bitsA && bitsB != BITS, "each branch retargets to its own target");
        // branch a's nBits on branch b's boundary block
        bytes4 err = _advance(bytes.concat(b2, _raw("b3 at a's nBits", hashOf["b2"], TS0 + 53_640, bitsA)), false);
        assertEq(err, BitcoinHeaderRelayBase.InvalidPoW.selector);
        bytes memory b3 = _mine("b3", hashOf["b2"], TS0 + 53_640, bitsB);
        bytes memory b4 = _mine("b4", hashOf["b3"], TS0 + 54_240, bitsB);
        _advance(bytes.concat(b2, b3, b4), true);
        assertEq(IRelay(n).tip(), hashOf["a4"], "branch b has less work so far");
        assertTrue(IRelay(n).blockTarget(hashOf["b3"]) != IRelay(n).blockTarget(hashOf["a3"]));
        _verify(bytes.concat(header["a3"], header["a4"]), E + 2016, 1, true);
        _verify(bytes.concat(b3, b4), E + 2016, 1, false);
    }

    function test_reorgsAcrossTheBoundaryWithProofOfWork() public {
        if (gasleft() < 1e12) vm.skip(true, "needs --gas-limit 9000000000000000000 (grinds some eleven million hashes)");
        _open();
        _branchA();
        _branchB();
        // the fed time runs out, then branch b takes the tip: a reorg across the boundary that starts a quarantine
        vm.warp(block.timestamp + 4 hours);
        vm.roll(block.number + 50);
        _advance(_mine("b5", hashOf["b4"], TS0 + 54_840, bitsB), true);
        assertEq(IRelay(n).tip(), hashOf["b5"]);
        assertGt(IRelay(n).quarantineEnd(), block.number);
        _verify(bytes.concat(header["b3"], header["b4"], header["b5"]), E + 2016, 2, true);
        _verify(bytes.concat(header["b2"], header["b3"]), E + 2015, 1, true);
        _verify(header["a1"], E + 2014, 0, true);
        _verify(bytes.concat(header["a3"], header["a4"]), E + 2016, 1, false);
        _verify(bytes.concat(header["a1"], header["a2"]), E + 2014, 1, false);
        // and back to branch a
        _advance(_mine("a5", hashOf["a4"], TS0 + 3000, bitsA), true);
        assertEq(IRelay(n).tip(), hashOf["a5"]);
        _verify(bytes.concat(header["a2"], header["a3"], header["a4"], header["a5"]), E + 2015, 3, true);
        _verify(bytes.concat(header["b3"], header["b4"], header["b5"]), E + 2016, 2, false);
        console2.log("mined boundary: hashes ground", ground, "views alike", nViews);
        console2.log("  calls alike", nSends, "events alike", nEvents);
        console2.log("  verifyBlock accepted alike", nVerified, "refused alike as not anchored", nUnanchored);
    }
}
