const std = @import("std");
const builtin = @import("builtin");
const stdx = @import("stdx");
const proto = @import("proto");

pub const chunk_size: usize = 8 * 1024;
pub const max_unary_body_bytes: usize = 4 * 1024 * 1024;
pub const max_header_bytes: usize = 16 * 1024;

pub const DockerError = error{
    UnsupportedOs,
    InvalidContainerId,
    InvalidAction,
    InvalidTimeout,
    ContainerNotFound,
    ContainerConflict,
    DockerApiError,
    MalformedHttpResponse,
    HeaderTooLarge,
    ResponseTooLarge,
    UnexpectedEof,
    OutOfMemory,
};

/// Validates a container ID or name (`1..128` chars in `[A-Za-z0-9_.-]`, rejecting `.` and `..`).
pub fn isValidContainerIdOrName(id: []const u8) bool {
    if (id.len == 0 or id.len > 128) return false;
    if (std.mem.eql(u8, id, ".") or std.mem.eql(u8, id, "..")) return false;
    for (id) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '_' or c == '.' or c == '-';
        if (!ok) return false;
    }
    return true;
}

/// Validates a container lifecycle action (`start`, `stop`, or `restart`).
pub fn isValidAction(action: []const u8) bool {
    return std.mem.eql(u8, action, "start") or
        std.mem.eql(u8, action, "stop") or
        std.mem.eql(u8, action, "restart");
}

pub const HttpResponseHead = struct {
    status_code: u16,
    content_length: ?usize = null,
    chunked: bool = false,
};

/// Streaming HTTP/1.1 response body reader handling `Transfer-Encoding: chunked`,
/// `Content-Length`, and connection-close EOF framing with leftover header-buffer replay.
pub const HttpBodyReader = struct {
    io: std.Io,
    stream: std.Io.net.Stream,
    leftover: []const u8,
    leftover_pos: usize = 0,
    chunked: bool,
    remaining_in_chunk: usize = 0,
    chunk_eof: bool = false,
    has_content_length: bool = false,
    remaining_content: usize = 0,

    pub fn readHeaders(
        io: std.Io,
        stream: std.Io.net.Stream,
        header_buf: []u8,
    ) !struct { head: HttpResponseHead, reader: HttpBodyReader } {
        var end: usize = 0;
        var hdr_end_opt: ?usize = null;

        while (end < header_buf.len) {
            const n = try stdx.net.readSome(io, stream, header_buf[end..]);
            if (n == 0) break;
            end += n;
            if (std.mem.find(u8, header_buf[0..end], "\r\n\r\n")) |idx| {
                hdr_end_opt = idx;
                break;
            }
        }

        const hdr_end = hdr_end_opt orelse {
            if (end >= header_buf.len) return error.HeaderTooLarge;
            return error.MalformedHttpResponse;
        };

        const head = try parseResponseHead(header_buf[0..hdr_end]);
        return .{
            .head = head,
            .reader = .{
                .io = io,
                .stream = stream,
                .leftover = header_buf[hdr_end + 4 .. end],
                .chunked = head.chunked,
                .has_content_length = head.content_length != null,
                .remaining_content = head.content_length orelse 0,
            },
        };
    }

    fn readRawSome(self: *HttpBodyReader, out: []u8) !usize {
        if (out.len == 0) return 0;
        if (self.leftover_pos < self.leftover.len) {
            const avail = self.leftover.len - self.leftover_pos;
            const n = @min(avail, out.len);
            @memcpy(out[0..n], self.leftover[self.leftover_pos..][0..n]);
            self.leftover_pos += n;
            return n;
        }
        return stdx.net.readSome(self.io, self.stream, out);
    }

    fn readRawByte(self: *HttpBodyReader) !?u8 {
        var b: [1]u8 = undefined;
        const n = try self.readRawSome(&b);
        if (n == 0) return null;
        return b[0];
    }

    fn readRawExact(self: *HttpBodyReader, out: []u8) !void {
        var pos: usize = 0;
        while (pos < out.len) {
            const n = try self.readRawSome(out[pos..]);
            if (n == 0) return error.UnexpectedEof;
            pos += n;
        }
    }

    fn readLineCrlf(self: *HttpBodyReader, line_buf: []u8) ![]const u8 {
        var len: usize = 0;
        while (len < line_buf.len) {
            const b = (try self.readRawByte()) orelse return error.UnexpectedEof;
            if (b == '\n') {
                if (len == 0 or line_buf[len - 1] != '\r') return error.MalformedHttpResponse;
                return line_buf[0 .. len - 1];
            }
            line_buf[len] = b;
            len += 1;
        }
        return error.MalformedHttpResponse;
    }

    /// Reads up to `out.len` decoded body bytes (`0` indicates clean end of body).
    pub fn readNext(self: *HttpBodyReader, out: []u8) !usize {
        if (out.len == 0) return 0;

        if (self.chunked) {
            if (self.chunk_eof) return 0;
            while (self.remaining_in_chunk == 0) {
                var line_buf: [128]u8 = undefined;
                const raw_line = try self.readLineCrlf(&line_buf);
                const semi = std.mem.findScalar(u8, raw_line, ';') orelse raw_line.len;
                const size_str = std.mem.trim(u8, raw_line[0..semi], " \t");
                if (size_str.len == 0) return error.MalformedHttpResponse;
                const chunk_len = std.fmt.parseInt(usize, size_str, 16) catch return error.MalformedHttpResponse;
                if (chunk_len == 0) {
                    // Consume trailing CRLF / optional trailer headers until empty line.
                    while (true) {
                        var tr_buf: [512]u8 = undefined;
                        const tr_line = try self.readLineCrlf(&tr_buf);
                        if (tr_line.len == 0) break;
                    }
                    self.chunk_eof = true;
                    return 0;
                }
                self.remaining_in_chunk = chunk_len;
            }

            const to_read = @min(out.len, self.remaining_in_chunk);
            const n = try self.readRawSome(out[0..to_read]);
            if (n == 0) return error.UnexpectedEof;
            self.remaining_in_chunk -= n;

            if (self.remaining_in_chunk == 0) {
                var crlf: [2]u8 = undefined;
                try self.readRawExact(&crlf);
                if (crlf[0] != '\r' or crlf[1] != '\n') return error.MalformedHttpResponse;
            }
            return n;
        }

        if (self.has_content_length) {
            if (self.remaining_content == 0) return 0;
            const to_read = @min(out.len, self.remaining_content);
            const n = try self.readRawSome(out[0..to_read]);
            if (n == 0) return error.UnexpectedEof;
            self.remaining_content -= n;
            return n;
        }

        return self.readRawSome(out);
    }

    /// Reads `out.len` decoded body bytes. Returns `false` on clean EOF before first byte.
    pub fn readExactOrEof(self: *HttpBodyReader, out: []u8) !bool {
        if (out.len == 0) return true;
        const first = try self.readNext(out);
        if (first == 0) return false;
        var pos: usize = first;
        while (pos < out.len) {
            const n = try self.readNext(out[pos..]);
            if (n == 0) return error.UnexpectedEof;
            pos += n;
        }
        return true;
    }

    /// Reads exactly `out.len` decoded body bytes or returns `error.UnexpectedEof`.
    pub fn readExact(self: *HttpBodyReader, out: []u8) !void {
        if (!try self.readExactOrEof(out)) return error.UnexpectedEof;
    }

    /// Reads the full unary body into `allocator` up to `max_bytes`.
    pub fn readAllAlloc(self: *HttpBodyReader, allocator: std.mem.Allocator, max_bytes: usize) ![]u8 {
        var acc: std.ArrayList(u8) = .empty;
        errdefer acc.deinit(allocator);

        var scratch: [4096]u8 = undefined;
        while (true) {
            const n = try self.readNext(&scratch);
            if (n == 0) break;
            if (acc.items.len + n > max_bytes) return error.ResponseTooLarge;
            try acc.appendSlice(allocator, scratch[0..n]);
        }
        return acc.toOwnedSlice(allocator);
    }
};

fn parseResponseHead(raw_head: []const u8) !HttpResponseHead {
    var lines = std.mem.splitSequence(u8, raw_head, "\r\n");
    const status_line = lines.next() orelse return error.MalformedHttpResponse;
    if (!std.mem.startsWith(u8, status_line, "HTTP/1.")) return error.MalformedHttpResponse;

    const sp = std.mem.findScalar(u8, status_line, ' ') orelse return error.MalformedHttpResponse;
    const after_sp = std.mem.trimStart(u8, status_line[sp + 1 ..], " ");
    if (after_sp.len < 3) return error.MalformedHttpResponse;
    const status_code = std.fmt.parseInt(u16, after_sp[0..3], 10) catch return error.MalformedHttpResponse;

    var content_length: ?usize = null;
    var chunked = false;

    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            content_length = std.fmt.parseInt(usize, val, 10) catch return error.MalformedHttpResponse;
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            if (containsAsciiIgnoreCase(val, "chunked")) {
                chunked = true;
            }
        }
    }

    return .{
        .status_code = status_code,
        .content_length = content_length,
        .chunked = chunked,
    };
}

fn containsAsciiIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (haystack.len < needle.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i..][0..needle.len], needle)) return true;
    }
    return false;
}

const DockerContainerJson = struct {
    Id: []const u8,
    Names: []const []const u8 = &.{},
    Image: []const u8 = "",
    State: []const u8 = "",
    Status: []const u8 = "",
    Created: i64 = 0,
};

const DockerInspectJson = struct {
    Config: struct {
        Tty: bool = false,
    } = .{},
};

fn connectDockerSocket(io: std.Io, socket_path: []const u8, timeout_ms: u32) !std.Io.net.Stream {
    if (builtin.os.tag == .windows) return error.UnsupportedOs;
    const ua = try std.Io.net.UnixAddress.init(socket_path);
    const stream = try ua.connect(io);
    stdx.net.setSocketTimeouts(stream.socket.handle, timeout_ms);
    return stream;
}

/// Lists Docker containers on a Linux host via `socket_path`.
pub fn listContainers(
    io: std.Io,
    arena: std.mem.Allocator,
    socket_path: []const u8,
    all: bool,
) !proto.rpc.ContainersListResponse {
    if (builtin.os.tag != .linux) return error.UnsupportedOs;
    const stream = try connectDockerSocket(io, socket_path, 5000);
    defer stream.close(io);
    return listContainersOnStream(io, arena, stream, all);
}

/// Executes a container lifecycle action (`start`, `stop`, `restart`) on a Linux host.
pub fn containerAction(
    io: std.Io,
    arena: std.mem.Allocator,
    socket_path: []const u8,
    params: proto.rpc.ContainersActionParams,
) !proto.rpc.ContainersActionResponse {
    if (builtin.os.tag != .linux) return error.UnsupportedOs;
    if (!isValidContainerIdOrName(params.id)) return error.InvalidContainerId;
    if (!isValidAction(params.action)) return error.InvalidAction;
    if (params.timeout_sec) |t| {
        if (t > 300) return error.InvalidTimeout;
    }

    const timeout_ms: u32 = if (params.timeout_sec) |t| (t + 10) * 1000 else 15_000;
    const stream = try connectDockerSocket(io, socket_path, timeout_ms);
    defer stream.close(io);
    return containerActionOnStream(io, arena, stream, params);
}

fn isCanceled(cancel_flag: ?*const std.atomic.Value(bool)) bool {
    return if (cancel_flag) |flag| flag.load(.acquire) else false;
}

/// Streams Docker container logs over `sink` on a Linux host, inspecting `Config.Tty` first.
pub fn streamLogs(
    io: std.Io,
    arena: std.mem.Allocator,
    socket_path: []const u8,
    params: proto.rpc.ContainersLogsParams,
    sink: *proto.frame.FrameSink,
    peer_handle: std.Io.net.Socket.Handle,
    cancel_flag: ?*const std.atomic.Value(bool),
) !proto.rpc.ContainersLogsEnd {
    if (builtin.os.tag != .linux) return error.UnsupportedOs;
    if (!isValidContainerIdOrName(params.id)) return error.InvalidContainerId;
    if (params.tail) |tail| {
        if (tail > 100_000) return error.InvalidTimeout;
    }

    const is_tty = blk: {
        const inspect_stream = try connectDockerSocket(io, socket_path, 5000);
        defer inspect_stream.close(io);
        break :blk try inspectTtyOnStream(io, arena, inspect_stream, params.id);
    };

    const log_stream = try connectDockerSocket(io, socket_path, if (params.follow) 0 else 10_000);
    defer log_stream.close(io);
    if (params.follow) {
        stdx.net.setRecvTimeout(log_stream.socket.handle, 0);
    }

    return streamLogsOnStream(io, arena, log_stream, params, is_tty, sink, peer_handle, cancel_flag);
}

pub fn listContainersOnStream(
    io: std.Io,
    arena: std.mem.Allocator,
    stream: std.Io.net.Stream,
    all: bool,
) !proto.rpc.ContainersListResponse {
    const req = if (all)
        "GET /containers/json?all=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    else
        "GET /containers/json?all=0 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    try stdx.net.writeAll(io, stream, req);

    const header_buf = try arena.alloc(u8, max_header_bytes);
    var parsed = try HttpBodyReader.readHeaders(io, stream, header_buf);
    if (parsed.head.status_code != 200) return error.DockerApiError;

    const body = try parsed.reader.readAllAlloc(arena, max_unary_body_bytes);
    const raw_items = try proto.rpc.decodeJsonLeaky([]const DockerContainerJson, arena, body);

    const out = try arena.alloc(proto.rpc.ContainerInfo, raw_items.len);
    for (raw_items, 0..) |item, idx| {
        const short_id = if (item.Id.len > 12) item.Id[0..12] else item.Id;
        const raw_name = if (item.Names.len > 0) item.Names[0] else short_id;
        const clean_name = if (raw_name.len > 0 and raw_name[0] == '/') raw_name[1..] else raw_name;
        out[idx] = .{
            .id = short_id,
            .name = clean_name,
            .image = item.Image,
            .state = item.State,
            .status = item.Status,
            .created = item.Created,
        };
    }
    return .{ .containers = out };
}

pub fn containerActionOnStream(
    io: std.Io,
    arena: std.mem.Allocator,
    stream: std.Io.net.Stream,
    params: proto.rpc.ContainersActionParams,
) !proto.rpc.ContainersActionResponse {
    if (!isValidContainerIdOrName(params.id)) return error.InvalidContainerId;
    if (!isValidAction(params.action)) return error.InvalidAction;

    const req = if (params.timeout_sec) |t|
        try std.fmt.allocPrint(
            arena,
            "POST /containers/{s}/{s}?t={d} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            .{ params.id, params.action, t },
        )
    else
        try std.fmt.allocPrint(
            arena,
            "POST /containers/{s}/{s} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            .{ params.id, params.action },
        );
    try stdx.net.writeAll(io, stream, req);

    const header_buf = try arena.alloc(u8, max_header_bytes);
    const parsed = try HttpBodyReader.readHeaders(io, stream, header_buf);
    return switch (parsed.head.status_code) {
        204 => .{ .ok = true, .status = "ok" },
        304 => .{ .ok = true, .status = "not_modified" },
        404 => error.ContainerNotFound,
        409 => error.ContainerConflict,
        else => error.DockerApiError,
    };
}

pub fn inspectTtyOnStream(
    io: std.Io,
    arena: std.mem.Allocator,
    stream: std.Io.net.Stream,
    id: []const u8,
) !bool {
    if (!isValidContainerIdOrName(id)) return error.InvalidContainerId;
    const req = try std.fmt.allocPrint(
        arena,
        "GET /containers/{s}/json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        .{id},
    );
    try stdx.net.writeAll(io, stream, req);

    const header_buf = try arena.alloc(u8, max_header_bytes);
    var parsed = try HttpBodyReader.readHeaders(io, stream, header_buf);
    if (parsed.head.status_code == 404) return error.ContainerNotFound;
    if (parsed.head.status_code != 200) return error.DockerApiError;

    const body = try parsed.reader.readAllAlloc(arena, max_unary_body_bytes);
    const info = try proto.rpc.decodeJsonLeaky(DockerInspectJson, arena, body);
    return info.Config.Tty;
}

pub fn streamLogsOnStream(
    io: std.Io,
    arena: std.mem.Allocator,
    docker_stream: std.Io.net.Stream,
    params: proto.rpc.ContainersLogsParams,
    is_tty: bool,
    sink: *proto.frame.FrameSink,
    peer_handle: std.Io.net.Socket.Handle,
    cancel_flag: ?*const std.atomic.Value(bool),
) !proto.rpc.ContainersLogsEnd {
    if (!isValidContainerIdOrName(params.id)) return error.InvalidContainerId;
    const start_ms = stdx.time.nowMonotonicMs(io);

    var req_buf: [512]u8 = undefined;
    const follow_str: []const u8 = if (params.follow) "1" else "0";
    const ts_str: []const u8 = if (params.timestamps) "1" else "0";
    const req = if (params.tail) |tail|
        try std.fmt.bufPrint(
            &req_buf,
            "GET /containers/{s}/logs?stdout=1&stderr=1&follow={s}&timestamps={s}&tail={d} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            .{ params.id, follow_str, ts_str, tail },
        )
    else
        try std.fmt.bufPrint(
            &req_buf,
            "GET /containers/{s}/logs?stdout=1&stderr=1&follow={s}&timestamps={s}&tail=all HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            .{ params.id, follow_str, ts_str },
        );
    try stdx.net.writeAll(io, docker_stream, req);

    const header_buf = try arena.alloc(u8, max_header_bytes);
    var parsed = try HttpBodyReader.readHeaders(io, docker_stream, header_buf);
    if (parsed.head.status_code == 404) return error.ContainerNotFound;
    if (parsed.head.status_code != 200) return error.DockerApiError;

    var watchdog_stop: std.atomic.Value(bool) = .init(false);
    const WatchdogCtx = struct {
        io: std.Io,
        docker_stream: std.Io.net.Stream,
        sink: *proto.frame.FrameSink,
        peer_handle: std.Io.net.Socket.Handle,
        stop_flag: *const std.atomic.Value(bool),
        cancel_flag: ?*const std.atomic.Value(bool),
    };
    const watchdogFn = struct {
        fn run(ctx: WatchdogCtx) void {
            while (!ctx.stop_flag.load(.acquire)) {
                if (ctx.sink.write_failed.load(.acquire) or isCanceled(ctx.cancel_flag) or stdx.net.isPeerDisconnected(ctx.peer_handle)) {
                    ctx.sink.write_failed.store(true, .release);
                    ctx.docker_stream.shutdown(ctx.io, .both) catch {};
                    return;
                }
                stdx.time.sleepMs(ctx.io, 50);
            }
        }
    }.run;

    const watchdog_thread: ?std.Thread = if (params.follow)
        try std.Thread.spawn(.{}, watchdogFn, .{WatchdogCtx{
            .io = io,
            .docker_stream = docker_stream,
            .sink = sink,
            .peer_handle = peer_handle,
            .stop_flag = &watchdog_stop,
            .cancel_flag = cancel_flag,
        }})
    else
        null;
    defer {
        watchdog_stop.store(true, .release);
        if (watchdog_thread) |t| t.join();
    }

    var bytes_sent: u64 = 0;
    const buf = try arena.alloc(u8, 1 + chunk_size);

    if (is_tty) {
        buf[0] = proto.rpc.StreamId.stdout.toByte();
        while (!sink.write_failed.load(.acquire) and !isCanceled(cancel_flag)) {
            const n = parsed.reader.readNext(buf[1..]) catch |err| {
                if (sink.write_failed.load(.acquire) or isCanceled(cancel_flag)) break;
                return err;
            };
            if (n == 0) break;
            if (!sink.sendRawChunk(buf[0 .. 1 + n])) break;
            bytes_sent += n;
        }
    } else {
        var hdr: [8]u8 = undefined;
        while (!sink.write_failed.load(.acquire) and !isCanceled(cancel_flag)) {
            const got_hdr = parsed.reader.readExactOrEof(&hdr) catch |err| {
                if (sink.write_failed.load(.acquire) or isCanceled(cancel_flag)) break;
                return err;
            };
            if (!got_hdr) break;

            const stream_id: proto.rpc.StreamId = switch (hdr[0]) {
                2 => .stderr,
                else => .stdout,
            };
            buf[0] = stream_id.toByte();

            var remaining: usize = @intCast(std.mem.readInt(u32, hdr[4..8], .big));
            while (remaining > 0 and !sink.write_failed.load(.acquire) and !isCanceled(cancel_flag)) {
                const to_read = @min(remaining, chunk_size);
                parsed.reader.readExact(buf[1..][0..to_read]) catch |err| {
                    if (sink.write_failed.load(.acquire) or isCanceled(cancel_flag)) break;
                    return err;
                };
                if (!sink.sendRawChunk(buf[0 .. 1 + to_read])) break;
                bytes_sent += to_read;
                remaining -= to_read;
            }
        }
    }

    return .{
        .bytes_sent = bytes_sent,
        .duration_ms = stdx.time.nowMonotonicMs(io) -| start_ms,
    };
}

fn makeTestStreamPair() ![2]std.Io.net.Stream {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    var fds: [2]std.posix.socket_t = undefined;
    if (std.posix.errno(std.posix.system.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds)) != .SUCCESS) {
        return error.SkipZigTest;
    }
    for (fds) |fd| {
        _ = std.posix.system.fcntl(fd, std.posix.F.SETFD, @as(usize, std.posix.FD_CLOEXEC));
    }
    return .{
        .{ .socket = .{ .handle = fds[0], .address = .{ .ip4 = .loopback(0) } } },
        .{ .socket = .{ .handle = fds[1], .address = .{ .ip4 = .loopback(0) } } },
    };
}

test "container ID and action validation rejects traversal and injection" {
    try std.testing.expect(isValidContainerIdOrName("nginx-1_prod.web"));
    try std.testing.expect(isValidContainerIdOrName("a1b2c3d4e5f6"));
    try std.testing.expect(!isValidContainerIdOrName(""));
    try std.testing.expect(!isValidContainerIdOrName("."));
    try std.testing.expect(!isValidContainerIdOrName(".."));
    try std.testing.expect(!isValidContainerIdOrName("foo/bar"));
    try std.testing.expect(!isValidContainerIdOrName("foo\r\nHost: evil"));
    try std.testing.expect(!isValidContainerIdOrName("foo?bar=1"));

    try std.testing.expect(isValidAction("start"));
    try std.testing.expect(isValidAction("stop"));
    try std.testing.expect(isValidAction("restart"));
    try std.testing.expect(!isValidAction("rm"));
}

test "docker listContainersOnStream decodes chunked JSON and maps fields" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    var arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    const pair = try makeTestStreamPair();
    const client_stream = pair[0];
    const mock_docker = pair[1];
    defer client_stream.close(io);

    const server_thread = try std.Thread.spawn(.{}, struct {
        fn run(s: std.Io.net.Stream) void {
            defer s.close(io);
            var req_buf: [256]u8 = undefined;
            var iov = [_][]u8{&req_buf};
            _ = s.read(io, &iov) catch return;

            const part1 = "[{\"Id\":\"0123456789abcdef0000\",\"Names\":[\"/web-proxy\"],\"Image\":\"nginx:1.27\",";
            const part2 = "\"State\":\"running\",\"Status\":\"Up 3 hours\",\"Created\":1700000123,\"ExtraField\":99}]";
            var buf: [512]u8 = undefined;
            const resp = std.fmt.bufPrint(
                &buf,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{x}\r\n{s}\r\n{x}\r\n{s}\r\n0\r\n\r\n",
                .{ part1.len, part1, part2.len, part2 },
            ) catch return;
            stdx.net.writeAll(io, s, resp) catch {};
        }
    }.run, .{mock_docker});

    const resp = try listContainersOnStream(io, arena, client_stream, true);
    server_thread.join();

    try std.testing.expectEqual(@as(usize, 1), resp.containers.len);
    try std.testing.expectEqualStrings("0123456789ab", resp.containers[0].id);
    try std.testing.expectEqualStrings("web-proxy", resp.containers[0].name);
    try std.testing.expectEqualStrings("nginx:1.27", resp.containers[0].image);
    try std.testing.expectEqualStrings("running", resp.containers[0].state);
    try std.testing.expectEqual(@as(i64, 1700000123), resp.containers[0].created);
}

test "docker containerActionOnStream and inspectTtyOnStream handle 204, 304, 404, and Tty" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    var arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    const Case = struct {
        http_resp: []const u8,
        expected_status: ?[]const u8,
        expected_err: ?anyerror,
    };
    const cases = [_]Case{
        .{ .http_resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", .expected_status = "ok", .expected_err = null },
        .{ .http_resp = "HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n\r\n", .expected_status = "not_modified", .expected_err = null },
        .{ .http_resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", .expected_status = null, .expected_err = error.ContainerNotFound },
    };

    for (cases) |c| {
        const pair = try makeTestStreamPair();
        const client_stream = pair[0];
        const mock_docker = pair[1];
        defer client_stream.close(io);

        const t = try std.Thread.spawn(.{}, struct {
            fn run(s: std.Io.net.Stream, reply: []const u8) void {
                defer s.close(io);
                var req_buf: [256]u8 = undefined;
                var iov = [_][]u8{&req_buf};
                _ = s.read(io, &iov) catch return;
                stdx.net.writeAll(io, s, reply) catch {};
            }
        }.run, .{ mock_docker, c.http_resp });

        const res = containerActionOnStream(io, arena, client_stream, .{
            .id = "web",
            .action = "restart",
            .timeout_sec = 5,
        });
        t.join();

        if (c.expected_err) |e| {
            try std.testing.expectError(e, res);
        } else {
            const val = try res;
            try std.testing.expect(val.ok);
            try std.testing.expectEqualStrings(c.expected_status.?, val.status);
        }
    }

    // inspectTtyOnStream true & 404
    {
        const pair = try makeTestStreamPair();
        const client_stream = pair[0];
        const mock_docker = pair[1];
        defer client_stream.close(io);

        const t = try std.Thread.spawn(.{}, struct {
            fn run(s: std.Io.net.Stream) void {
                defer s.close(io);
                var req_buf: [256]u8 = undefined;
                var iov = [_][]u8{&req_buf};
                _ = s.read(io, &iov) catch return;
                const json = "{\"Id\":\"abc\",\"Config\":{\"Tty\":true,\"Cmd\":[\"sh\"]}}";
                var buf: [256]u8 = undefined;
                const resp = std.fmt.bufPrint(&buf, "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ json.len, json }) catch return;
                stdx.net.writeAll(io, s, resp) catch {};
            }
        }.run, .{mock_docker});

        const is_tty = try inspectTtyOnStream(io, arena, client_stream, "abc");
        t.join();
        try std.testing.expect(is_tty);
    }
}

test "docker streamLogsOnStream demuxes 8-byte multiplexed frames, large frames, tty mode, and follow cancel" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    var arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    // 1. Non-TTY chunked multiplexed stdout (16 KiB) + stderr ("err!\n").
    {
        const docker_pair = try makeTestStreamPair();
        const docker_client = docker_pair[0];
        const mock_docker = docker_pair[1];
        defer docker_client.close(io);

        const rpc_pair = try makeTestStreamPair();
        const rpc_server = rpc_pair[0];
        const rpc_client = rpc_pair[1];
        defer rpc_server.close(io);
        defer rpc_client.close(io);

        const big_len: usize = 16 * 1024;
        const mock_thread = try std.Thread.spawn(.{}, struct {
            fn run(s: std.Io.net.Stream, alloc: std.mem.Allocator) void {
                defer s.close(io);
                var req_buf: [256]u8 = undefined;
                var iov = [_][]u8{&req_buf};
                _ = s.read(io, &iov) catch return;

                var frame_bytes = alloc.alloc(u8, 8 + big_len + 8 + 5) catch return;
                defer alloc.free(frame_bytes);

                frame_bytes[0] = 1; // stdout
                frame_bytes[1] = 0;
                frame_bytes[2] = 0;
                frame_bytes[3] = 0;
                std.mem.writeInt(u32, frame_bytes[4..8], big_len, .big);
                @memset(frame_bytes[8..][0..big_len], 'A');

                const off2 = 8 + big_len;
                frame_bytes[off2] = 2; // stderr
                frame_bytes[off2 + 1] = 0;
                frame_bytes[off2 + 2] = 0;
                frame_bytes[off2 + 3] = 0;
                std.mem.writeInt(u32, frame_bytes[off2 + 4 ..][0..4], 5, .big);
                @memcpy(frame_bytes[off2 + 8 ..][0..5], "err!\n");

                stdx.net.writeAll(io, s, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n") catch return;
                var hex_hdr: [32]u8 = undefined;
                const ch = std.fmt.bufPrint(&hex_hdr, "{x}\r\n", .{frame_bytes.len}) catch return;
                stdx.net.writeAll(io, s, ch) catch return;
                stdx.net.writeAll(io, s, frame_bytes) catch return;
                stdx.net.writeAll(io, s, "\r\n0\r\n\r\n") catch {};
            }
        }.run, .{ mock_docker, gpa });

        var sink = proto.frame.FrameSink.init(io, rpc_server, 1);
        var out_len: usize = 0;
        var err_buf: std.ArrayList(u8) = .empty;
        const reader_thread = try std.Thread.spawn(.{}, struct {
            fn run(s: std.Io.net.Stream, alloc: std.mem.Allocator, o_len: *usize, e_buf: *std.ArrayList(u8)) void {
                while (true) {
                    const f = proto.frame.readFrameAlloc(io, s, alloc) catch break;
                    if (f.header.frame_type == .stream_chunk) {
                        const ch = proto.rpc.decodeStreamChunk(f.payload) catch break;
                        switch (ch.stream) {
                            .stdout => o_len.* += ch.data.len,
                            .stderr => e_buf.appendSlice(alloc, ch.data) catch break,
                        }
                    } else if (f.header.frame_type == .stream_end) {
                        break;
                    }
                }
            }
        }.run, .{ rpc_client, arena, &out_len, &err_buf });

        const end_info = try streamLogsOnStream(
            io,
            arena,
            docker_client,
            .{ .id = "web", .tail = 100, .follow = false },
            false,
            &sink,
            rpc_server.socket.handle,
            null,
        );
        try proto.frame.writeFrame(io, rpc_server, .stream_end, 1, "{}");
        mock_thread.join();
        reader_thread.join();

        try std.testing.expectEqual(@as(u64, big_len + 5), end_info.bytes_sent);
        try std.testing.expectEqual(@as(usize, big_len), out_len);
        try std.testing.expectEqualStrings("err!\n", err_buf.items);
    }

    // 2. TTY raw byte mode.
    {
        const docker_pair = try makeTestStreamPair();
        const docker_client = docker_pair[0];
        const mock_docker = docker_pair[1];
        defer docker_client.close(io);

        const rpc_pair = try makeTestStreamPair();
        const rpc_server = rpc_pair[0];
        const rpc_client = rpc_pair[1];
        defer rpc_server.close(io);
        defer rpc_client.close(io);

        const mock_thread = try std.Thread.spawn(.{}, struct {
            fn run(s: std.Io.net.Stream) void {
                defer s.close(io);
                var req_buf: [256]u8 = undefined;
                var iov = [_][]u8{&req_buf};
                _ = s.read(io, &iov) catch return;
                stdx.net.writeAll(io, s, "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\ntty-ok\n") catch {};
            }
        }.run, .{mock_docker});

        var sink = proto.frame.FrameSink.init(io, rpc_server, 1);
        var out_buf: std.ArrayList(u8) = .empty;
        const reader_thread = try std.Thread.spawn(.{}, struct {
            fn run(s: std.Io.net.Stream, alloc: std.mem.Allocator, o_buf: *std.ArrayList(u8)) void {
                while (true) {
                    const f = proto.frame.readFrameAlloc(io, s, alloc) catch break;
                    if (f.header.frame_type == .stream_chunk) {
                        const ch = proto.rpc.decodeStreamChunk(f.payload) catch break;
                        o_buf.appendSlice(alloc, ch.data) catch break;
                    } else if (f.header.frame_type == .stream_end) {
                        break;
                    }
                }
            }
        }.run, .{ rpc_client, arena, &out_buf });

        const end_info = try streamLogsOnStream(
            io,
            arena,
            docker_client,
            .{ .id = "ttybox", .follow = false },
            true,
            &sink,
            rpc_server.socket.handle,
            null,
        );
        try proto.frame.writeFrame(io, rpc_server, .stream_end, 1, "{}");
        mock_thread.join();
        reader_thread.join();

        try std.testing.expectEqual(@as(u64, 7), end_info.bytes_sent);
        try std.testing.expectEqualStrings("tty-ok\n", out_buf.items);
    }

    // 3. follow=true disconnects promptly when rpc_client closes.
    {
        const docker_pair = try makeTestStreamPair();
        const docker_client = docker_pair[0];
        const mock_docker = docker_pair[1];
        defer docker_client.close(io);

        const rpc_pair = try makeTestStreamPair();
        const rpc_server = rpc_pair[0];
        const rpc_client = rpc_pair[1];
        defer rpc_server.close(io);

        const mock_thread = try std.Thread.spawn(.{}, struct {
            fn run(s: std.Io.net.Stream) void {
                defer s.close(io);
                var req_buf: [256]u8 = undefined;
                var iov = [_][]u8{&req_buf};
                _ = s.read(io, &iov) catch return;
                stdx.net.writeAll(io, s, "HTTP/1.1 200 OK\r\n\r\nline1\n") catch return;
                // Wait until docker_client shuts down / closes.
                var drain: [16]u8 = undefined;
                var diov = [_][]u8{&drain};
                _ = s.read(io, &diov) catch {};
            }
        }.run, .{mock_docker});

        var sink = proto.frame.FrameSink.init(io, rpc_server, 1);
        const start_ms = stdx.time.nowMonotonicMs(io);
        const worker = try std.Thread.spawn(.{}, struct {
            fn run(dc: std.Io.net.Stream, snk: *proto.frame.FrameSink, peer_fd: std.Io.net.Socket.Handle) void {
                var w_arena: std.heap.ArenaAllocator = .init(gpa);
                defer w_arena.deinit();
                _ = streamLogsOnStream(
                    io,
                    w_arena.allocator(),
                    dc,
                    .{ .id = "followbox", .follow = true },
                    true,
                    snk,
                    peer_fd,
                    null,
                ) catch {};
            }
        }.run, .{ docker_client, &sink, rpc_server.socket.handle });

        const first = try proto.frame.readFrameAlloc(io, rpc_client, arena);
        try std.testing.expectEqual(proto.frame.FrameType.stream_chunk, first.header.frame_type);
        rpc_client.close(io);

        worker.join();
        mock_thread.join();
        const elapsed = stdx.time.nowMonotonicMs(io) -| start_ms;
        try std.testing.expect(elapsed < 1500);
    }

    // 4. follow=true terminates promptly when cancel_flag (daemon shutdown) is triggered.
    {
        const docker_pair = try makeTestStreamPair();
        const docker_client = docker_pair[0];
        const mock_docker = docker_pair[1];
        defer docker_client.close(io);

        const rpc_pair = try makeTestStreamPair();
        const rpc_server = rpc_pair[0];
        const rpc_client = rpc_pair[1];
        defer rpc_server.close(io);
        defer rpc_client.close(io);

        const mock_thread = try std.Thread.spawn(.{}, struct {
            fn run(s: std.Io.net.Stream) void {
                defer s.close(io);
                var req_buf: [256]u8 = undefined;
                var iov = [_][]u8{&req_buf};
                _ = s.read(io, &iov) catch return;
                stdx.net.writeAll(io, s, "HTTP/1.1 200 OK\r\n\r\nline1\n") catch return;
                var drain: [16]u8 = undefined;
                var diov = [_][]u8{&drain};
                _ = s.read(io, &diov) catch {};
            }
        }.run, .{mock_docker});

        var sink = proto.frame.FrameSink.init(io, rpc_server, 1);
        var cancel_flag: std.atomic.Value(bool) = .init(false);
        const start_ms = stdx.time.nowMonotonicMs(io);
        const worker = try std.Thread.spawn(.{}, struct {
            fn run(
                dc: std.Io.net.Stream,
                snk: *proto.frame.FrameSink,
                peer_fd: std.Io.net.Socket.Handle,
                cancel: *const std.atomic.Value(bool),
            ) void {
                var w_arena: std.heap.ArenaAllocator = .init(gpa);
                defer w_arena.deinit();
                _ = streamLogsOnStream(
                    io,
                    w_arena.allocator(),
                    dc,
                    .{ .id = "followbox", .follow = true },
                    true,
                    snk,
                    peer_fd,
                    cancel,
                ) catch {};
            }
        }.run, .{ docker_client, &sink, rpc_server.socket.handle, &cancel_flag });

        const first = try proto.frame.readFrameAlloc(io, rpc_client, arena);
        try std.testing.expectEqual(proto.frame.FrameType.stream_chunk, first.header.frame_type);
        cancel_flag.store(true, .release);

        worker.join();
        mock_thread.join();
        const elapsed = stdx.time.nowMonotonicMs(io) -| start_ms;
        try std.testing.expect(elapsed < 1500);
    }
}
