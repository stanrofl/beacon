const std = @import("std");

pub const LabelKV = struct {
    key: []const u8,
    value: []const u8,
};

pub const Capabilities = struct {
    allow_exec: bool = false,
    allow_containers: bool = false,
    allow_update: bool = true,
};

pub const RequestEnvelope = struct {
    id: []const u8,
    target_node_id: []const u8,
    ts: i64,
    nonce: []const u8,
    key_id: []const u8,
    method: []const u8,
    params_json: []const u8 = "{}",
    sig: []const u8,
};

pub const ErrorPayload = struct {
    code: []const u8,
    message: []const u8,
};

pub const DiskUsage = struct {
    mount: []const u8,
    used_bytes: u64,
    total_bytes: u64,
};

pub const HealthResponse = struct {
    node_id: []const u8,
    hostname: []const u8,
    agent_version: []const u8,
    os: []const u8,
    arch: []const u8,
    labels: []const LabelKV,
    capabilities: Capabilities,
    uptime_sec: u64,
    cpu_percent_x100: u32,
    cpu_percent: f64,
    mem_used_bytes: u64,
    mem_total_bytes: u64,
    disks: []const DiskUsage,
};

pub const ExecRunParams = struct {
    argv: []const []const u8,
    cwd: ?[]const u8 = null,
    timeout_sec: u32 = 0,
};

pub const ExecStreamEnd = struct {
    exit_code: i32,
    duration_ms: u64,
    timed_out: bool = false,
    signal: ?u8 = null,
};

pub const ContainersListParams = struct {
    all: bool = false,
};

pub const ContainerInfo = struct {
    id: []const u8,
    name: []const u8,
    image: []const u8,
    state: []const u8,
    status: []const u8,
    created: i64,
};

pub const ContainersListResponse = struct {
    containers: []const ContainerInfo,
};

pub const ContainersActionParams = struct {
    id: []const u8,
    action: []const u8,
    timeout_sec: ?u32 = null,
};

pub const ContainersActionResponse = struct {
    ok: bool,
    status: []const u8,
};

pub const ContainersLogsParams = struct {
    id: []const u8,
    tail: ?u32 = 100,
    follow: bool = false,
    timestamps: bool = false,
};

pub const ContainersLogsEnd = struct {
    bytes_sent: u64,
    duration_ms: u64,
};

pub const AgentUpdateParams = struct {
    manifest_url: []const u8,
    sig_url: ?[]const u8 = null,
    force: bool = false,
};

pub const AgentUpdateResponse = struct {
    ok: bool,
    old_version: []const u8,
    new_version: []const u8,
    target: []const u8,
    restarting: bool,
};

pub const StreamId = enum(u8) {
    stdout = 0x01,
    stderr = 0x02,

    pub fn fromByte(b: u8) error{InvalidStreamId}!StreamId {
        return switch (b) {
            0x01 => .stdout,
            0x02 => .stderr,
            else => error.InvalidStreamId,
        };
    }

    pub fn toByte(self: StreamId) u8 {
        return switch (self) {
            .stdout => 0x01,
            .stderr => 0x02,
        };
    }
};

pub const StreamChunk = struct {
    stream: StreamId,
    data: []const u8,
};

pub const StreamChunkError = error{
    InvalidStreamChunk,
    InvalidStreamId,
};

/// Encodes a binary `StreamChunk` payload (`1B stream_id + raw bytes`).
pub fn encodeStreamChunkAlloc(
    allocator: std.mem.Allocator,
    stream: StreamId,
    data: []const u8,
) error{OutOfMemory}![]u8 {
    const out = try allocator.alloc(u8, 1 + data.len);
    out[0] = stream.toByte();
    if (data.len > 0) {
        @memcpy(out[1..], data);
    }
    return out;
}

/// Decodes a binary `StreamChunk` payload without copying `data`.
pub fn decodeStreamChunk(payload: []const u8) StreamChunkError!StreamChunk {
    if (payload.len < 1) return error.InvalidStreamChunk;
    const stream = try StreamId.fromByte(payload[0]);
    return .{
        .stream = stream,
        .data = payload[1..],
    };
}

/// Serializes any RPC value into compact JSON allocated from `allocator`.
pub fn encodeJsonAlloc(allocator: std.mem.Allocator, value: anytype) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    try std.json.Stringify.value(value, .{}, &out.writer);
    return allocator.dupe(u8, out.written());
}

/// Deserializes JSON bytes into `T` using an arena allocator.
pub fn decodeJsonLeaky(comptime T: type, arena: std.mem.Allocator, payload: []const u8) !T {
    return std.json.parseFromSliceLeaky(T, arena, payload, .{
        .ignore_unknown_fields = true,
    });
}

test "stream chunk binary codec roundtrip" {
    const gpa = std.testing.allocator;
    const encoded = try encodeStreamChunkAlloc(gpa, .stderr, "hello beacon\n");
    defer gpa.free(encoded);

    const decoded = try decodeStreamChunk(encoded);
    try std.testing.expectEqual(StreamId.stderr, decoded.stream);
    try std.testing.expectEqualStrings("hello beacon\n", decoded.data);

    try std.testing.expectError(error.InvalidStreamChunk, decodeStreamChunk(&.{}));
    try std.testing.expectError(error.InvalidStreamId, decodeStreamChunk(&[_]u8{0x99}));
}

test "json encode and decode roundtrip" {
    var arena_impl: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();

    const err_in: ErrorPayload = .{ .code = "ERR_UNAUTHORIZED", .message = "bad sig" };
    const raw = try encodeJsonAlloc(arena, err_in);
    const err_out = try decodeJsonLeaky(ErrorPayload, arena, raw);
    try std.testing.expectEqualStrings(err_in.code, err_out.code);
    try std.testing.expectEqualStrings(err_in.message, err_out.message);

    const exec_in: ExecRunParams = .{
        .argv = &.{ "/bin/echo", "hi" },
        .cwd = "/tmp",
        .timeout_sec = 30,
    };
    const exec_raw = try encodeJsonAlloc(arena, exec_in);
    const exec_out = try decodeJsonLeaky(ExecRunParams, arena, exec_raw);
    try std.testing.expectEqual(@as(usize, 2), exec_out.argv.len);
    try std.testing.expectEqualStrings("/bin/echo", exec_out.argv[0]);
    try std.testing.expectEqualStrings("/tmp", exec_out.cwd.?);
    try std.testing.expectEqual(@as(u32, 30), exec_out.timeout_sec);

    const end_in: ExecStreamEnd = .{
        .exit_code = 143,
        .duration_ms = 1005,
        .timed_out = true,
        .signal = 15,
    };
    const end_raw = try encodeJsonAlloc(arena, end_in);
    const end_out = try decodeJsonLeaky(ExecStreamEnd, arena, end_raw);
    try std.testing.expectEqual(@as(i32, 143), end_out.exit_code);
    try std.testing.expectEqual(@as(u64, 1005), end_out.duration_ms);
    try std.testing.expect(end_out.timed_out);
    try std.testing.expectEqual(@as(?u8, 15), end_out.signal);

    const cl_in: ContainersListParams = .{ .all = true };
    const cl_raw = try encodeJsonAlloc(arena, cl_in);
    const cl_out = try decodeJsonLeaky(ContainersListParams, arena, cl_raw);
    try std.testing.expect(cl_out.all);

    const cl_resp_in: ContainersListResponse = .{
        .containers = &.{.{
            .id = "0123456789ab",
            .name = "nginx",
            .image = "nginx:alpine",
            .state = "running",
            .status = "Up 2 hours",
            .created = 1700000000,
        }},
    };
    const cl_resp_raw = try encodeJsonAlloc(arena, cl_resp_in);
    const cl_resp_out = try decodeJsonLeaky(ContainersListResponse, arena, cl_resp_raw);
    try std.testing.expectEqual(@as(usize, 1), cl_resp_out.containers.len);
    try std.testing.expectEqualStrings("nginx", cl_resp_out.containers[0].name);

    const act_in: ContainersActionParams = .{ .id = "nginx", .action = "restart", .timeout_sec = 10 };
    const act_raw = try encodeJsonAlloc(arena, act_in);
    const act_out = try decodeJsonLeaky(ContainersActionParams, arena, act_raw);
    try std.testing.expectEqualStrings("restart", act_out.action);
    try std.testing.expectEqual(@as(?u32, 10), act_out.timeout_sec);

    const logs_in: ContainersLogsParams = .{ .id = "nginx", .tail = null, .follow = true, .timestamps = true };
    const logs_raw = try encodeJsonAlloc(arena, logs_in);
    const logs_out = try decodeJsonLeaky(ContainersLogsParams, arena, logs_raw);
    try std.testing.expect(logs_out.tail == null);
    try std.testing.expect(logs_out.follow);
    try std.testing.expect(logs_out.timestamps);

    const upd_in: AgentUpdateParams = .{
        .manifest_url = "https://releases.example.com/beacon/manifest.json",
        .sig_url = "https://releases.example.com/beacon/manifest.json.sig",
        .force = true,
    };
    const upd_raw = try encodeJsonAlloc(arena, upd_in);
    const upd_out = try decodeJsonLeaky(AgentUpdateParams, arena, upd_raw);
    try std.testing.expectEqualStrings(upd_in.manifest_url, upd_out.manifest_url);
    try std.testing.expectEqualStrings(upd_in.sig_url.?, upd_out.sig_url.?);
    try std.testing.expect(upd_out.force);

    const upd_resp_in: AgentUpdateResponse = .{
        .ok = true,
        .old_version = "0.1.0",
        .new_version = "0.2.0",
        .target = "aarch64-macos",
        .restarting = true,
    };
    const upd_resp_raw = try encodeJsonAlloc(arena, upd_resp_in);
    const upd_resp_out = try decodeJsonLeaky(AgentUpdateResponse, arena, upd_resp_raw);
    try std.testing.expect(upd_resp_out.ok);
    try std.testing.expectEqualStrings("0.1.0", upd_resp_out.old_version);
    try std.testing.expectEqualStrings("0.2.0", upd_resp_out.new_version);
    try std.testing.expectEqualStrings("aarch64-macos", upd_resp_out.target);
    try std.testing.expect(upd_resp_out.restarting);
}
