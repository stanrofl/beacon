const std = @import("std");

/// Returns current wall-clock Unix epoch seconds.
pub fn nowUnixSec(io: std.Io) i64 {
    return std.Io.Clock.real.now(io).toSeconds();
}

/// Returns monotonic awake timestamp in milliseconds.
pub fn nowMonotonicMs(io: std.Io) u64 {
    const ms = std.Io.Clock.awake.now(io).toMilliseconds();
    return if (ms <= 0) 0 else @intCast(ms);
}

/// Sleeps for `ms` milliseconds on the awake clock.
pub fn sleepMs(io: std.Io, ms: u64) void {
    const clamped: i64 = @intCast(@min(ms, std.math.maxInt(i64)));
    std.Io.sleep(io, .fromMilliseconds(clamped), .awake) catch {};
}

test "time utilities return non-zero timestamps" {
    const io = std.testing.io;
    const t0 = nowMonotonicMs(io);
    sleepMs(io, 5);
    const t1 = nowMonotonicMs(io);
    try std.testing.expect(t1 >= t0);
    try std.testing.expect(nowUnixSec(io) > 1_700_000_000);
}
