const std = @import("std");
const stdx = @import("stdx");
const proto = @import("proto.zig");

pub const FrameType = enum(u8) {
    request = 0x01,
    response = 0x02,
    stream_chunk = 0x03,
    stream_end = 0x04,
    err = 0xFF,

    pub fn fromByte(b: u8) error{InvalidFrameType}!FrameType {
        return switch (b) {
            0x01 => .request,
            0x02 => .response,
            0x03 => .stream_chunk,
            0x04 => .stream_end,
            0xFF => .err,
            else => error.InvalidFrameType,
        };
    }

    pub fn toByte(self: FrameType) u8 {
        return switch (self) {
            .request => 0x01,
            .response => 0x02,
            .stream_chunk => 0x03,
            .stream_end => 0x04,
            .err => 0xFF,
        };
    }
};

pub const FrameHeader = struct {
    version: u8 = proto.protocol_version,
    frame_type: FrameType,
    request_id: u32,
    payload_len: u32,

    pub fn encode(self: FrameHeader) [proto.header_len]u8 {
        var out: [proto.header_len]u8 = undefined;
        out[0] = proto.magic[0];
        out[1] = proto.magic[1];
        out[2] = self.version;
        out[3] = self.frame_type.toByte();
        std.mem.writeInt(u32, out[4..8], self.request_id, .big);
        std.mem.writeInt(u32, out[8..12], self.payload_len, .big);
        return out;
    }
};

pub const Frame = struct {
    header: FrameHeader,
    payload: []u8,
};

pub const DecodeHeaderError = error{
    InvalidMagic,
    UnsupportedVersion,
    InvalidFrameType,
    FrameTooLarge,
};

/// Extracts the big-endian `request_id` from a raw 12-byte header (used when replying to version mismatches).
pub fn extractRequestId(raw: [proto.header_len]u8) u32 {
    return std.mem.readInt(u32, raw[4..8], .big);
}

/// Validates and decodes a 12-byte big-endian frame header.
pub fn decodeHeader(raw: [proto.header_len]u8) DecodeHeaderError!FrameHeader {
    if (raw[0] != proto.magic[0] or raw[1] != proto.magic[1]) {
        return error.InvalidMagic;
    }
    if (raw[2] != proto.protocol_version) {
        return error.UnsupportedVersion;
    }
    const frame_type = try FrameType.fromByte(raw[3]);
    const request_id = std.mem.readInt(u32, raw[4..8], .big);
    const payload_len = std.mem.readInt(u32, raw[8..12], .big);
    if (payload_len > proto.max_frame_bytes) {
        return error.FrameTooLarge;
    }
    return .{
        .version = raw[2],
        .frame_type = frame_type,
        .request_id = request_id,
        .payload_len = payload_len,
    };
}

/// Writes a framed message (`header + payload`) to `stream`.
pub fn writeFrame(
    io: std.Io,
    stream: std.Io.net.Stream,
    frame_type: FrameType,
    request_id: u32,
    payload: []const u8,
) !void {
    if (payload.len > proto.max_frame_bytes) return error.FrameTooLarge;
    const hdr: FrameHeader = .{
        .frame_type = frame_type,
        .request_id = request_id,
        .payload_len = @intCast(payload.len),
    };
    const raw_hdr = hdr.encode();
    try stdx.net.writeAll(io, stream, &raw_hdr);
    if (payload.len > 0) {
        try stdx.net.writeAll(io, stream, payload);
    }
}

/// Writes a framed message (`header + payload`) to `stream` before monotonic `deadline_ms`.
pub fn writeFrameDeadline(
    io: std.Io,
    stream: std.Io.net.Stream,
    frame_type: FrameType,
    request_id: u32,
    payload: []const u8,
    deadline_ms: u64,
) !void {
    if (payload.len > proto.max_frame_bytes) return error.FrameTooLarge;
    const hdr: FrameHeader = .{
        .frame_type = frame_type,
        .request_id = request_id,
        .payload_len = @intCast(payload.len),
    };
    const raw_hdr = hdr.encode();
    try stdx.net.writeAllDeadline(io, stream, &raw_hdr, deadline_ms);
    if (payload.len > 0) {
        try stdx.net.writeAllDeadline(io, stream, payload, deadline_ms);
    }
}

/// Reads and validates a raw 12-byte header from `stream`.
pub fn readHeader(io: std.Io, stream: std.Io.net.Stream) ![proto.header_len]u8 {
    var raw: [proto.header_len]u8 = undefined;
    try stdx.net.readExact(io, stream, &raw);
    return raw;
}

/// Reads a raw 12-byte header from `stream` before monotonic `deadline_ms`.
pub fn readHeaderDeadline(io: std.Io, stream: std.Io.net.Stream, deadline_ms: u64) ![proto.header_len]u8 {
    var raw: [proto.header_len]u8 = undefined;
    try stdx.net.readExactDeadline(io, stream, &raw, deadline_ms);
    return raw;
}

/// Reads a complete frame from `stream`, validating header bounds before allocating payload storage.
pub fn readFrameAlloc(
    io: std.Io,
    stream: std.Io.net.Stream,
    allocator: std.mem.Allocator,
) !Frame {
    const raw_hdr = try readHeader(io, stream);
    const hdr = try decodeHeader(raw_hdr);
    const payload = try allocator.alloc(u8, hdr.payload_len);
    errdefer allocator.free(payload);
    if (hdr.payload_len > 0) {
        try stdx.net.readExact(io, stream, payload);
    }
    return .{
        .header = hdr,
        .payload = payload,
    };
}

/// Reads a complete frame from `stream` before monotonic `deadline_ms`.
/// Enforces a total deadline across both POSIX and Windows.
pub fn readFrameAllocDeadline(
    io: std.Io,
    stream: std.Io.net.Stream,
    allocator: std.mem.Allocator,
    deadline_ms: u64,
) !Frame {
    const raw_hdr = try readHeaderDeadline(io, stream, deadline_ms);
    const hdr = try decodeHeader(raw_hdr);
    const payload = try allocator.alloc(u8, hdr.payload_len);
    errdefer allocator.free(payload);
    if (hdr.payload_len > 0) {
        try stdx.net.readExactDeadline(io, stream, payload, deadline_ms);
    }
    return .{
        .header = hdr,
        .payload = payload,
    };
}

/// Thread-safe binary `StreamChunk` frame sink over a connected stream.
pub const FrameSink = struct {
    io: std.Io,
    stream: std.Io.net.Stream,
    request_id: u32,
    send_timeout_ms: u32 = 10_000,
    write_mutex: std.Io.Mutex = .init,
    write_failed: std.atomic.Value(bool) = .init(false),

    pub fn init(io: std.Io, stream: std.Io.net.Stream, request_id: u32) FrameSink {
        return .{
            .io = io,
            .stream = stream,
            .request_id = request_id,
        };
    }

    /// Sends a pre-prefixed chunk (`chunk_with_prefix[0]` = StreamId byte, `[1..]` = payload bytes).
    /// Enforces `send_timeout_ms` via `writeFrameDeadline` so stalled peers are bounded on both POSIX and Windows.
    pub fn sendRawChunk(self: *FrameSink, chunk_with_prefix: []const u8) bool {
        if (self.write_failed.load(.acquire)) return false;

        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);

        if (self.write_failed.load(.acquire)) return false;
        const write_res = if (self.send_timeout_ms > 0)
            writeFrameDeadline(
                self.io,
                self.stream,
                .stream_chunk,
                self.request_id,
                chunk_with_prefix,
                stdx.time.nowMonotonicMs(self.io) + self.send_timeout_ms,
            )
        else
            writeFrame(self.io, self.stream, .stream_chunk, self.request_id, chunk_with_prefix);
        write_res catch {
            self.write_failed.store(true, .release);
            return false;
        };
        return true;
    }
};

test "frame header encode and decode roundtrip" {
    const hdr: FrameHeader = .{
        .frame_type = .request,
        .request_id = 42,
        .payload_len = 128,
    };
    const encoded = hdr.encode();
    try std.testing.expectEqualSlices(u8, "BC", encoded[0..2]);
    const decoded = try decodeHeader(encoded);
    try std.testing.expectEqual(hdr.version, decoded.version);
    try std.testing.expectEqual(hdr.frame_type, decoded.frame_type);
    try std.testing.expectEqual(hdr.request_id, decoded.request_id);
    try std.testing.expectEqual(hdr.payload_len, decoded.payload_len);
}

test "frame header rejects invalid magic, unsupported version, bad type, and oversize frame" {
    const base: FrameHeader = .{
        .frame_type = .response,
        .request_id = 7,
        .payload_len = 10,
    };

    var bad_magic = base.encode();
    bad_magic[0] = 'G';
    bad_magic[1] = 'E';
    try std.testing.expectError(error.InvalidMagic, decodeHeader(bad_magic));

    var bad_ver = base.encode();
    bad_ver[2] = 0x99;
    try std.testing.expectError(error.UnsupportedVersion, decodeHeader(bad_ver));
    try std.testing.expectEqual(@as(u32, 7), extractRequestId(bad_ver));

    var bad_type = base.encode();
    bad_type[3] = 0x55;
    try std.testing.expectError(error.InvalidFrameType, decodeHeader(bad_type));

    const oversize: FrameHeader = .{
        .frame_type = .request,
        .request_id = 1,
        .payload_len = proto.max_frame_bytes + 1,
    };
    try std.testing.expectError(error.FrameTooLarge, decodeHeader(oversize.encode()));
}

test "readFrameAllocDeadline times out cleanly on idle peer and reads valid frame before deadline" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    const gpa = std.testing.allocator;

    var fds: [2]std.posix.socket_t = undefined;
    try std.testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(std.posix.system.socketpair(
        std.posix.AF.UNIX,
        std.posix.SOCK.STREAM,
        0,
        &fds,
    )));
    for (fds) |fd| {
        _ = std.posix.system.fcntl(fd, std.posix.F.SETFD, @as(usize, std.posix.FD_CLOEXEC));
    }
    const s0: std.Io.net.Stream = .{ .socket = .{ .handle = fds[0], .address = .{ .ip4 = .loopback(0) } } };
    const s1: std.Io.net.Stream = .{ .socket = .{ .handle = fds[1], .address = .{ .ip4 = .loopback(0) } } };
    defer s0.close(io);
    defer s1.close(io);

    // 1. Idle peer hits deadline cleanly.
    const short_dl = stdx.time.nowMonotonicMs(io) + 40;
    try std.testing.expectError(error.ConnectionTimedOut, readFrameAllocDeadline(io, s0, gpa, short_dl));

    // 2. Valid frame succeeds before deadline.
    const long_dl = stdx.time.nowMonotonicMs(io) + 2000;
    try writeFrameDeadline(io, s1, .response, 9, "{\"ok\":true}", long_dl);
    const f = try readFrameAllocDeadline(io, s0, gpa, long_dl);
    defer gpa.free(f.payload);
    try std.testing.expectEqual(FrameType.response, f.header.frame_type);
    try std.testing.expectEqual(@as(u32, 9), f.header.request_id);
    try std.testing.expectEqualStrings("{\"ok\":true}", f.payload);
}
