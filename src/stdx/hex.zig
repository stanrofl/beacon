const std = @import("std");

pub const DecodeError = error{
    InvalidHexLength,
    InvalidHexChar,
};

const hex_alphabet = "0123456789abcdef";

/// Encodes `bytes` as lowercase hex into `out` and returns the written slice.
pub fn encodeLower(bytes: []const u8, out: []u8) []const u8 {
    std.debug.assert(out.len >= bytes.len * 2);
    for (bytes, 0..) |b, i| {
        out[i * 2] = hex_alphabet[b >> 4];
        out[i * 2 + 1] = hex_alphabet[b & 0x0f];
    }
    return out[0 .. bytes.len * 2];
}

/// Decodes an exact-length hex string (case-insensitive) into `[N]u8`.
pub fn decodeExact(comptime N: usize, hex_str: []const u8) DecodeError![N]u8 {
    if (hex_str.len != N * 2) return error.InvalidHexLength;
    var out: [N]u8 = undefined;
    for (0..N) |i| {
        const hi = try nibble(hex_str[i * 2]);
        const lo = try nibble(hex_str[i * 2 + 1]);
        out[i] = (hi << 4) | lo;
    }
    return out;
}

fn nibble(ch: u8) DecodeError!u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => error.InvalidHexChar,
    };
}

test "hex encode and decode roundtrip" {
    const raw = [_]u8{ 0x00, 0x0f, 0xab, 0xcd, 0xef, 0x12 };
    var buf: [12]u8 = undefined;
    const encoded = encodeLower(&raw, &buf);
    try std.testing.expectEqualStrings("000fabcdef12", encoded);

    const decoded = try decodeExact(6, "000FaBcDeF12");
    try std.testing.expectEqualSlices(u8, &raw, &decoded);

    try std.testing.expectError(error.InvalidHexLength, decodeExact(6, "000f"));
    try std.testing.expectError(error.InvalidHexChar, decodeExact(2, "00zz"));
}
