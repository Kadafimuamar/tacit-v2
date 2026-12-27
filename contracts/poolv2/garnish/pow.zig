// Garnish proof-of-work: find nonce with SHA-256(s || nonce as a 32-byte big-endian word || 0x0d) < 2^(256-bits).
// The 65-byte message is the transcript's own `hash(13, s, word(nonce))` (opening.mjs hash: data then tag byte).
const std = @import("std");
var state: [32]u8 = undefined;
export fn seed() [*]u8 { return &state; }
export fn grind(bits: u32, start: u64, stride: u64, limit: u64) u64 {
    var buf: [65]u8 = [_]u8{0} ** 65;
    @memcpy(buf[0..32], &state);
    buf[64] = 13;
    var n: u64 = start;
    var tries: u64 = 0;
    while (tries < limit) : ({ n += stride; tries += 1; }) {
        std.mem.writeInt(u64, buf[56..64], n, .big);
        var out: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(&buf, &out, .{});
        if (@clz(std.mem.readInt(u256, &out, .big)) >= bits) return n;
    }
    return std.math.maxInt(u64);
}
