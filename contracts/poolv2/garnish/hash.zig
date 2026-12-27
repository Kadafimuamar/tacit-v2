const std = @import("std");
export fn keccak(input: [*]const u8,len:usize,out:*[32]u8) void {
 std.crypto.hash.sha3.Keccak256.hash(input[0..len],out,.{});
}
