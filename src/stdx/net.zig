const std = @import("std");
const builtin = @import("builtin");
const time = @import("time.zig");

/// Returns true if `addr` is an unspecified wildcard bind address (`0.0.0.0`, `::`, or `::ffff:0.0.0.0`).
pub fn isUnspecifiedAddress(addr: std.Io.net.IpAddress) bool {
    return switch (addr) {
        .ip4 => |ip4| std.mem.eql(u8, &ip4.bytes, &.{ 0, 0, 0, 0 }),
        .ip6 => |ip6| blk: {
            const zero_v6: [16]u8 = @splat(0);
            if (std.mem.eql(u8, &ip6.bytes, &zero_v6)) break :blk true;
            if (std.Io.net.Ip4Address.fromIp6(ip6)) |mapped| {
                break :blk std.mem.eql(u8, &mapped.bytes, &.{ 0, 0, 0, 0 });
            }
            break :blk false;
        },
    };
}

/// Trims whitespace and strips optional `[` `]` brackets around IPv6 host literals.
pub fn stripHostBrackets(host: []const u8) []const u8 {
    var trimmed = std.mem.trim(u8, host, " \t\r\n");
    if (trimmed.len >= 2 and trimmed[0] == '[' and trimmed[trimmed.len - 1] == ']') {
        trimmed = trimmed[1 .. trimmed.len - 1];
    }
    return trimmed;
}

pub const HostPort = struct {
    host: []const u8,
    port: u16,
    has_explicit_port: bool,
};

pub const ParseHostPortError = error{
    InvalidAddress,
    InvalidPort,
};

/// Parses `<host>`, `<host>:<port>`, `[<ipv6>]`, or `[<ipv6>]:<port>` using `default_port` when omitted.
/// Bare IPv6 literals (two or more colons without brackets) are returned with `default_port`.
pub fn parseHostPort(spec: []const u8, default_port: u16) ParseHostPortError!HostPort {
    const trimmed = std.mem.trim(u8, spec, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidAddress;

    if (trimmed[0] == '[') {
        const close_idx = std.mem.findScalar(u8, trimmed, ']') orelse return error.InvalidAddress;
        const host = std.mem.trim(u8, trimmed[1..close_idx], " \t");
        if (host.len == 0) return error.InvalidAddress;
        const rest = trimmed[close_idx + 1 ..];
        if (rest.len == 0) {
            return .{ .host = host, .port = default_port, .has_explicit_port = false };
        }
        if (rest[0] != ':') return error.InvalidAddress;
        const port_str = rest[1..];
        if (port_str.len == 0) return error.InvalidPort;
        const port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidPort;
        if (port == 0) return error.InvalidPort;
        return .{ .host = host, .port = port, .has_explicit_port = true };
    }

    var colon_count: usize = 0;
    var first_colon: usize = 0;
    for (trimmed, 0..) |c, idx| {
        if (c == ':') {
            if (colon_count == 0) first_colon = idx;
            colon_count += 1;
        }
    }

    if (colon_count == 0) {
        return .{ .host = trimmed, .port = default_port, .has_explicit_port = false };
    }
    if (colon_count == 1) {
        const host = std.mem.trim(u8, trimmed[0..first_colon], " \t");
        const port_str = trimmed[first_colon + 1 ..];
        if (port_str.len == 0) return error.InvalidPort;
        const port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidPort;
        if (port == 0) return error.InvalidPort;
        return .{ .host = host, .port = port, .has_explicit_port = true };
    }
    // 2+ colons without brackets: treat as bare IPv6 literal.
    return .{ .host = trimmed, .port = default_port, .has_explicit_port = false };
}

/// Returns true if `host` refers to localhost or a loopback IP (`127.0.0.0/8`, `::1`, `::ffff:127.x.x.x`).
pub fn isLoopbackHost(host: []const u8) bool {
    const clean = stripHostBrackets(host);
    if (clean.len == 0) return false;
    if (std.ascii.eqlIgnoreCase(clean, "localhost")) return true;
    const addr = std.Io.net.IpAddress.parse(clean, 0) catch return false;
    return switch (addr) {
        .ip4 => |ip4| ip4.bytes[0] == 127,
        .ip6 => |ip6| blk: {
            const loopback_v6 = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
            if (std.mem.eql(u8, &ip6.bytes, &loopback_v6)) break :blk true;
            if (std.Io.net.Ip4Address.fromIp6(ip6)) |mapped| {
                break :blk mapped.bytes[0] == 127;
            }
            break :blk false;
        },
    };
}

/// Heuristic indicating whether `spec` looks like an ad-hoc network target rather than a saved node ID.
pub fn looksLikeDirectAddress(spec: []const u8) bool {
    const trimmed = std.mem.trim(u8, spec, " \t\r\n");
    if (trimmed.len == 0) return false;
    if (std.mem.findAny(u8, trimmed, "@:[") != null) return true;
    if (std.ascii.eqlIgnoreCase(trimmed, "localhost")) return true;
    if (std.Io.net.IpAddress.parse(trimmed, 0)) |_| return true else |_| {}
    return false;
}

/// Resolves an IP literal (including bracketed IPv6) or hostname into a concrete `IpAddress`.
fn resolveBindAddress(io: std.Io, host: []const u8, port: u16) !std.Io.net.IpAddress {
    const clean = stripHostBrackets(host);
    if (std.Io.net.IpAddress.resolve(io, clean, port)) |addr| {
        return addr;
    } else |_| {}

    const hn = try std.Io.net.HostName.init(clean);
    var canonical_buf: [std.Io.net.HostName.max_len]u8 = undefined;
    var results_buf: [16]std.Io.net.HostName.LookupResult = undefined;
    var queue: std.Io.Queue(std.Io.net.HostName.LookupResult) = .init(&results_buf);
    try hn.lookup(io, &queue, .{
        .port = port,
        .canonical_name_buffer = &canonical_buf,
    });
    while (queue.getOneUncancelable(io)) |item| {
        switch (item) {
            .address => |addr| return addr,
            .canonical_name => {},
        }
    } else |_| {}
    return error.UnknownHostName;
}

/// Binds and listens on `host:port` with `reuse_address = true`.
/// Accepts IPv4/IPv6 literals (including bracketed IPv6) and hostnames, and rejects
/// resolved wildcard addresses (`0.0.0.0`, `::`, `::ffff:0.0.0.0`) unless `allow_any_listen` is true.
pub fn listen(io: std.Io, host: []const u8, port: u16, allow_any_listen: bool) !std.Io.net.Server {
    const addr = try resolveBindAddress(io, host, port);
    if (!allow_any_listen and isUnspecifiedAddress(addr)) {
        return error.UnsafeWildcardBind;
    }
    return addr.listen(io, .{ .reuse_address = true });
}

/// Polls a listening socket for incoming connections up to `timeout_ms` on POSIX so accept loops
/// can periodically check shutdown flags without touching the listening fd from another thread.
/// Always returns `true` on Windows.
pub fn waitAcceptReady(handle: std.Io.net.Socket.Handle, timeout_ms: u32) !bool {
    if (builtin.os.tag == .windows) return true;
    var pfds = [_]std.posix.pollfd{.{
        .fd = handle,
        .events = std.posix.POLL.IN,
        .revents = 0,
    }};
    const clamped_ms: i32 = @intCast(@min(timeout_ms, @as(u32, std.math.maxInt(i32))));
    const n = try std.posix.poll(&pfds, clamped_ms);
    return n > 0;
}

fn sleepCancelableMs(io: std.Io, timeout_ms: u64) void {
    const clamped: i64 = @intCast(@min(timeout_ms, std.math.maxInt(i64)));
    std.Io.sleep(io, .fromMilliseconds(clamped), .awake) catch return;
}

fn connectUnbounded(io: std.Io, host: []const u8, port: u16) !std.Io.net.Stream {
    const clean = stripHostBrackets(host);
    if (std.Io.net.IpAddress.parse(clean, port)) |addr| {
        return addr.connect(io, .{ .mode = .stream, .timeout = .none });
    } else |_| {
        const hn = try std.Io.net.HostName.init(clean);
        return hn.connect(io, port, .{ .mode = .stream, .timeout = .none });
    }
}

/// Connects to `host:port` (IP literal or hostname) and applies socket timeouts.
/// Uses `std.Io.Select` cancellation so `timeout_ms` bounds DNS resolution, dual-stack
/// parallel connect (`HostName.connect`), and TCP handshake across POSIX and Windows.
pub fn connect(io: std.Io, host: []const u8, port: u16, timeout_ms: u32) !std.Io.net.Stream {
    if (timeout_ms == 0) {
        return connectUnbounded(io, host, port);
    }

    const ConnectOutcome = union(enum) {
        connected: anyerror!std.Io.net.Stream,
        timed_out: void,
    };

    var select_buf: [2]ConnectOutcome = undefined;
    var select: std.Io.Select(ConnectOutcome) = .init(io, &select_buf);
    defer {
        while (select.cancel()) |rem| switch (rem) {
            .connected => |res| if (res) |s| s.close(io) else |_| {},
            .timed_out => {},
        };
    }

    const spawn_ok = blk: {
        select.concurrent(.connected, connectUnbounded, .{ io, host, port }) catch break :blk false;
        select.concurrent(.timed_out, sleepCancelableMs, .{ io, @as(u64, timeout_ms) }) catch break :blk false;
        break :blk true;
    };

    const stream = if (spawn_ok) switch (try select.await()) {
        .connected => |res| try res,
        .timed_out => return error.ConnectionTimedOut,
    } else blk: {
        // Drain any raced connection before falling back if Io concurrency is unavailable.
        while (select.cancel()) |rem| switch (rem) {
            .connected => |res| if (res) |s| s.close(io) else |_| {},
            .timed_out => {},
        };
        if (builtin.os.tag != .windows) {
            const deadline_ms = time.nowMonotonicMs(io) + timeout_ms;
            if (std.Io.net.IpAddress.parse(stripHostBrackets(host), port)) |addr| {
                break :blk try connectPosixAddress(io, addr, deadline_ms);
            } else |_| {}
        }
        break :blk try connectUnbounded(io, host, port);
    };

    setSocketTimeouts(stream.socket.handle, timeout_ms);
    return stream;
}

const PosixSockAddr = extern union {
    any: std.posix.sockaddr,
    in: std.posix.sockaddr.in,
    in6: std.posix.sockaddr.in6,
};

fn ipToPosixSockAddr(addr: std.Io.net.IpAddress, storage: *PosixSockAddr) std.posix.socklen_t {
    return switch (addr) {
        .ip4 => |ip4| blk: {
            const addr_raw: *align(1) const u32 = @ptrCast(&ip4.bytes);
            storage.in = .{
                .port = std.mem.nativeToBig(u16, ip4.port),
                .addr = addr_raw.*,
            };
            break :blk @sizeOf(std.posix.sockaddr.in);
        },
        .ip6 => |ip6| blk: {
            storage.in6 = .{
                .port = std.mem.nativeToBig(u16, ip6.port),
                .flowinfo = ip6.flow,
                .addr = ip6.bytes,
                .scope_id = ip6.interface.index,
            };
            break :blk @sizeOf(std.posix.sockaddr.in6);
        },
    };
}

fn mapPosixConnectErrno(e: std.posix.E) anyerror {
    return switch (e) {
        .CONNREFUSED => error.ConnectionRefused,
        .TIMEDOUT => error.ConnectionTimedOut,
        .CONNRESET => error.ConnectionResetByPeer,
        .HOSTUNREACH => error.HostUnreachable,
        .NETUNREACH => error.NetworkUnreachable,
        .NETDOWN => error.NetworkDown,
        .ACCES, .PERM => error.AccessDenied,
        .ADDRNOTAVAIL => error.AddressUnavailable,
        .AFNOSUPPORT => error.AddressFamilyUnsupported,
        .NOMEM, .NOBUFS => error.SystemResources,
        else => std.posix.unexpectedErrno(e),
    };
}

fn connectPosixAddress(
    io: std.Io,
    addr: std.Io.net.IpAddress,
    deadline_ms: u64,
) !std.Io.net.Stream {
    if (builtin.os.tag == .windows) unreachable;

    const family: u32 = switch (addr) {
        .ip4 => std.posix.AF.INET,
        .ip6 => std.posix.AF.INET6,
    };
    const rc_sock = std.posix.system.socket(family, std.posix.SOCK.STREAM, 0);
    switch (std.posix.errno(rc_sock)) {
        .SUCCESS => {},
        .MFILE => return error.ProcessFdQuotaExceeded,
        .NFILE => return error.SystemFdQuotaExceeded,
        .NOMEM, .NOBUFS => return error.SystemResources,
        .AFNOSUPPORT => return error.AddressFamilyUnsupported,
        else => |e| return std.posix.unexpectedErrno(e),
    }
    const fd: std.posix.socket_t = @intCast(rc_sock);
    errdefer _ = std.posix.system.close(fd);

    _ = std.posix.system.fcntl(fd, std.posix.F.SETFD, @as(usize, std.posix.FD_CLOEXEC));

    const getfl_rc = std.posix.system.fcntl(fd, std.posix.F.GETFL, @as(usize, 0));
    if (std.posix.errno(getfl_rc) != .SUCCESS) {
        return std.posix.unexpectedErrno(std.posix.errno(getfl_rc));
    }
    const orig_flags: usize = @intCast(getfl_rc);
    const nonblock_bit: usize = @as(u32, @bitCast(std.posix.O{ .NONBLOCK = true }));
    const setfl_nb = std.posix.system.fcntl(fd, std.posix.F.SETFL, orig_flags | nonblock_bit);
    if (std.posix.errno(setfl_nb) != .SUCCESS) {
        return std.posix.unexpectedErrno(std.posix.errno(setfl_nb));
    }

    var storage: PosixSockAddr = undefined;
    const addr_len = ipToPosixSockAddr(addr, &storage);

    var in_progress = false;
    while (true) {
        const rc = std.posix.system.connect(fd, &storage.any, addr_len);
        switch (std.posix.errno(rc)) {
            .SUCCESS => break,
            .INTR => continue,
            .INPROGRESS, .AGAIN => {
                in_progress = true;
                break;
            },
            else => |e| return mapPosixConnectErrno(e),
        }
    }

    if (in_progress) {
        const now = time.nowMonotonicMs(io);
        if (now >= deadline_ms) return error.ConnectionTimedOut;
        const remaining = deadline_ms - now;
        const poll_ms: i32 = @intCast(@min(remaining, @as(u64, std.math.maxInt(i32))));

        var pfds = [_]std.posix.pollfd{.{
            .fd = fd,
            .events = std.posix.POLL.OUT,
            .revents = 0,
        }};
        const ready = try std.posix.poll(&pfds, poll_ms);
        if (ready == 0) return error.ConnectionTimedOut;

        var so_err: i32 = 0;
        var opt_len: std.posix.socklen_t = @sizeOf(i32);
        const gs_rc = std.posix.system.getsockopt(
            fd,
            std.posix.SOL.SOCKET,
            std.posix.SO.ERROR,
            std.mem.asBytes(&so_err).ptr,
            &opt_len,
        );
        if (std.posix.errno(gs_rc) != .SUCCESS) {
            return std.posix.unexpectedErrno(std.posix.errno(gs_rc));
        }
        if (so_err != 0) {
            const err_enum: std.posix.E = @fromBackingInt(@as(u16, @intCast(so_err)));
            return mapPosixConnectErrno(err_enum);
        }
    }

    const setfl_blk = std.posix.system.fcntl(fd, std.posix.F.SETFL, orig_flags);
    if (std.posix.errno(setfl_blk) != .SUCCESS) {
        return std.posix.unexpectedErrno(std.posix.errno(setfl_blk));
    }

    return .{
        .socket = .{
            .handle = fd,
            .address = addr,
        },
    };
}

/// Applies receive and send timeouts to an open stream socket on POSIX targets.
pub fn setSocketTimeouts(handle: std.Io.net.Socket.Handle, timeout_ms: u32) void {
    if (timeout_ms == 0) return;
    setRecvTimeout(handle, timeout_ms);
    setSendTimeout(handle, timeout_ms);
}

/// Sets `SO_RCVTIMEO` on POSIX targets (`0` clears the timeout).
pub fn setRecvTimeout(handle: std.Io.net.Socket.Handle, timeout_ms: u32) void {
    setSockTimeout(handle, std.posix.SO.RCVTIMEO, timeout_ms);
}

/// Sets `SO_SNDTIMEO` on POSIX targets (`0` clears the timeout).
pub fn setSendTimeout(handle: std.Io.net.Socket.Handle, timeout_ms: u32) void {
    setSockTimeout(handle, std.posix.SO.SNDTIMEO, timeout_ms);
}

fn setSockTimeout(handle: std.Io.net.Socket.Handle, opt_name: u32, timeout_ms: u32) void {
    if (builtin.os.tag == .windows) return;
    const secs: i64 = @intCast(timeout_ms / 1000);
    const usecs: i64 = @intCast((timeout_ms % 1000) * 1000);
    const tv: std.posix.timeval = .{
        .sec = @intCast(secs),
        .usec = @intCast(usecs),
    };
    std.posix.setsockopt(handle, std.posix.SOL.SOCKET, opt_name, std.mem.asBytes(&tv)) catch {};
}

/// Non-blocking check for whether the remote peer has closed or reset the socket.
pub fn isPeerDisconnected(handle: std.Io.net.Socket.Handle) bool {
    if (builtin.os.tag == .windows) return false;

    var pfds = [_]std.posix.pollfd{.{
        .fd = handle,
        .events = std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR,
        .revents = 0,
    }};
    const n = std.posix.poll(&pfds, 0) catch return false;
    if (n == 0) return false;

    const revents = pfds[0].revents;
    if ((revents & (std.posix.POLL.HUP | std.posix.POLL.ERR | std.posix.POLL.NVAL)) != 0) {
        return true;
    }
    if ((revents & std.posix.POLL.IN) != 0) {
        var peek_buf: [1]u8 = undefined;
        const rc = std.posix.system.recvfrom(
            handle,
            &peek_buf,
            1,
            std.posix.MSG.PEEK | std.posix.MSG.DONTWAIT,
            null,
            null,
        );
        return switch (std.posix.errno(rc)) {
            .SUCCESS => rc == 0,
            .AGAIN, .INTR => false,
            else => true,
        };
    }
    return false;
}

test "isPeerDisconnected detects closed socketpair peer" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    var fds: [2]std.posix.socket_t = undefined;
    try std.testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(std.posix.system.socketpair(
        std.posix.AF.UNIX,
        std.posix.SOCK.STREAM,
        0,
        &fds,
    )));
    const s0: std.Io.net.Stream = .{ .socket = .{ .handle = fds[0], .address = .{ .ip4 = .loopback(0) } } };
    const s1: std.Io.net.Stream = .{ .socket = .{ .handle = fds[1], .address = .{ .ip4 = .loopback(0) } } };
    defer s0.close(io);

    try std.testing.expect(!isPeerDisconnected(s0.socket.handle));
    s1.close(io);
    try std.testing.expect(isPeerDisconnected(s0.socket.handle));
}

/// Reads up to `buf.len` bytes from `stream` (`0` indicates clean EOF).
/// Uses POSIX `recvfrom` directly on Unix so `SO_RCVTIMEO` (`EAGAIN`) maps cleanly to
/// `error.ConnectionTimedOut` instead of triggering `std.Io.Threaded.errnoBug(.AGAIN)`.
pub fn readSome(io: std.Io, stream: std.Io.net.Stream, buf: []u8) !usize {
    if (buf.len == 0) return 0;
    if (builtin.os.tag == .windows) {
        var iov = [_][]u8{buf};
        return stream.read(io, &iov);
    }

    while (true) {
        const rc = std.posix.system.recvfrom(
            stream.socket.handle,
            buf.ptr,
            buf.len,
            0,
            null,
            null,
        );
        switch (std.posix.errno(rc)) {
            .SUCCESS => return @intCast(rc),
            .INTR => continue,
            .AGAIN, .TIMEDOUT => return error.ConnectionTimedOut,
            .CONNRESET => return error.ConnectionResetByPeer,
            .PIPE, .NOTCONN => return error.SocketUnconnected,
            .NETDOWN => return error.NetworkDown,
            .NOMEM, .NOBUFS => return error.SystemResources,
            else => |e| return std.posix.unexpectedErrno(e),
        }
    }
}

/// Reads exactly `buf.len` bytes from `stream`, returning `error.EndOfStream` on early close.
pub fn readExact(io: std.Io, stream: std.Io.net.Stream, buf: []u8) !void {
    var pos: usize = 0;
    while (pos < buf.len) {
        const n = try readSome(io, stream, buf[pos..]);
        if (n == 0) return error.EndOfStream;
        pos += n;
    }
}

/// Reads exactly `buf.len` bytes from `stream` before monotonic `deadline_ms`.
/// Enforces a total deadline across all chunks on both POSIX (via `poll`) and Windows
/// (via `std.Io.Select` + `AlertableSyscall` cancellation).
pub fn readExactDeadline(io: std.Io, stream: std.Io.net.Stream, buf: []u8, deadline_ms: u64) !void {
    if (buf.len == 0) return;
    if (builtin.os.tag == .windows) {
        const now = time.nowMonotonicMs(io);
        if (now >= deadline_ms) return error.ConnectionTimedOut;
        const remaining_ms = deadline_ms - now;

        const ReadOutcome = union(enum) {
            done: anyerror!void,
            timed_out: void,
        };
        var select_buf: [2]ReadOutcome = undefined;
        var select: std.Io.Select(ReadOutcome) = .init(io, &select_buf);
        defer select.cancelDiscard();

        select.concurrent(.done, readExact, .{ io, stream, buf }) catch return readExact(io, stream, buf);
        select.concurrent(.timed_out, sleepCancelableMs, .{ io, remaining_ms }) catch {
            select.cancelDiscard();
            return readExact(io, stream, buf);
        };
        return switch (try select.await()) {
            .done => |res| res,
            .timed_out => error.ConnectionTimedOut,
        };
    }

    var pos: usize = 0;
    while (pos < buf.len) {
        const now = time.nowMonotonicMs(io);
        if (now >= deadline_ms) return error.ConnectionTimedOut;
        const remaining = deadline_ms - now;
        const poll_ms: i32 = @intCast(@min(remaining, @as(u64, std.math.maxInt(i32))));

        var pfds = [_]std.posix.pollfd{.{
            .fd = stream.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        const ready = try std.posix.poll(&pfds, poll_ms);
        if (ready == 0) return error.ConnectionTimedOut;
        if ((pfds[0].revents & std.posix.POLL.NVAL) != 0) return error.SocketUnconnected;

        const rc = std.posix.system.recvfrom(
            stream.socket.handle,
            buf[pos..].ptr,
            buf.len - pos,
            std.posix.MSG.DONTWAIT,
            null,
            null,
        );
        switch (std.posix.errno(rc)) {
            .SUCCESS => {
                const n: usize = @intCast(rc);
                if (n == 0) return error.EndOfStream;
                pos += n;
            },
            .INTR, .AGAIN => continue,
            .TIMEDOUT => return error.ConnectionTimedOut,
            .CONNRESET => return error.ConnectionResetByPeer,
            .PIPE, .NOTCONN => return error.SocketUnconnected,
            .NETDOWN => return error.NetworkDown,
            .NOMEM, .NOBUFS => return error.SystemResources,
            else => |e| return std.posix.unexpectedErrno(e),
        }
    }
}

/// Writes all bytes in `data` to `stream` and flushes.
/// Uses POSIX `sendto(..., MSG_NOSIGNAL)` directly on Unix so `SO_SNDTIMEO` (`EAGAIN`) maps cleanly
/// to `error.ConnectionTimedOut` instead of triggering `std.Io.Threaded.errnoBug(.AGAIN)`.
pub fn writeAll(io: std.Io, stream: std.Io.net.Stream, data: []const u8) !void {
    if (data.len == 0) return;
    if (builtin.os.tag == .windows) {
        var write_buf: [4096]u8 = undefined;
        var writer = stream.writer(io, &write_buf);
        writer.interface.writeAll(data) catch |err| switch (err) {
            error.WriteFailed => return writer.err.?,
        };
        writer.interface.flush() catch |err| switch (err) {
            error.WriteFailed => return writer.err.?,
        };
        return;
    }

    var pos: usize = 0;
    while (pos < data.len) {
        const rc = std.posix.system.sendto(
            stream.socket.handle,
            data[pos..].ptr,
            data.len - pos,
            std.posix.MSG.NOSIGNAL,
            null,
            0,
        );
        switch (std.posix.errno(rc)) {
            .SUCCESS => {
                const n: usize = @intCast(rc);
                if (n == 0) return error.SocketUnconnected;
                pos += n;
            },
            .INTR => continue,
            .AGAIN, .TIMEDOUT => return error.ConnectionTimedOut,
            .CONNRESET => return error.ConnectionResetByPeer,
            .PIPE, .NOTCONN => return error.SocketUnconnected,
            .NETDOWN => return error.NetworkDown,
            .NOMEM, .NOBUFS => return error.SystemResources,
            else => |e| return std.posix.unexpectedErrno(e),
        }
    }
}

/// Writes all bytes in `data` to `stream` before monotonic `deadline_ms`.
/// Enforces a total deadline on both POSIX (via `poll`) and Windows (via `std.Io.Select` cancellation).
pub fn writeAllDeadline(io: std.Io, stream: std.Io.net.Stream, data: []const u8, deadline_ms: u64) !void {
    if (data.len == 0) return;
    if (builtin.os.tag == .windows) {
        const now = time.nowMonotonicMs(io);
        if (now >= deadline_ms) return error.ConnectionTimedOut;
        const remaining_ms = deadline_ms - now;

        const WriteOutcome = union(enum) {
            done: anyerror!void,
            timed_out: void,
        };
        var select_buf: [2]WriteOutcome = undefined;
        var select: std.Io.Select(WriteOutcome) = .init(io, &select_buf);
        defer select.cancelDiscard();

        select.concurrent(.done, writeAll, .{ io, stream, data }) catch return writeAll(io, stream, data);
        select.concurrent(.timed_out, sleepCancelableMs, .{ io, remaining_ms }) catch {
            select.cancelDiscard();
            return writeAll(io, stream, data);
        };
        return switch (try select.await()) {
            .done => |res| res,
            .timed_out => error.ConnectionTimedOut,
        };
    }

    var pos: usize = 0;
    while (pos < data.len) {
        const now = time.nowMonotonicMs(io);
        if (now >= deadline_ms) return error.ConnectionTimedOut;
        const remaining = deadline_ms - now;
        const poll_ms: i32 = @intCast(@min(remaining, @as(u64, std.math.maxInt(i32))));

        var pfds = [_]std.posix.pollfd{.{
            .fd = stream.socket.handle,
            .events = std.posix.POLL.OUT,
            .revents = 0,
        }};
        const ready = try std.posix.poll(&pfds, poll_ms);
        if (ready == 0) return error.ConnectionTimedOut;
        if ((pfds[0].revents & (std.posix.POLL.ERR | std.posix.POLL.HUP | std.posix.POLL.NVAL)) != 0) {
            return error.SocketUnconnected;
        }

        const rc = std.posix.system.sendto(
            stream.socket.handle,
            data[pos..].ptr,
            data.len - pos,
            std.posix.MSG.NOSIGNAL | std.posix.MSG.DONTWAIT,
            null,
            0,
        );
        switch (std.posix.errno(rc)) {
            .SUCCESS => {
                const n: usize = @intCast(rc);
                if (n == 0) return error.SocketUnconnected;
                pos += n;
            },
            .INTR, .AGAIN => continue,
            .TIMEDOUT => return error.ConnectionTimedOut,
            .CONNRESET => return error.ConnectionResetByPeer,
            .PIPE, .NOTCONN => return error.SocketUnconnected,
            .NETDOWN => return error.NetworkDown,
            .NOMEM, .NOBUFS => return error.SystemResources,
            else => |e| return std.posix.unexpectedErrno(e),
        }
    }
}

test "isUnspecifiedAddress detects wildcard IPv4, IPv6, and IPv4-mapped IPv6 forms" {
    try std.testing.expect(isUnspecifiedAddress(try std.Io.net.IpAddress.parse("0.0.0.0", 9470)));
    try std.testing.expect(isUnspecifiedAddress(try std.Io.net.IpAddress.parse("::", 9470)));
    try std.testing.expect(isUnspecifiedAddress(try std.Io.net.IpAddress.parse("::0", 9470)));
    try std.testing.expect(isUnspecifiedAddress(try std.Io.net.IpAddress.parse("0:0:0:0:0:0:0:0", 9470)));
    try std.testing.expect(isUnspecifiedAddress(try std.Io.net.IpAddress.parse("::ffff:0.0.0.0", 9470)));
    try std.testing.expect(!isUnspecifiedAddress(try std.Io.net.IpAddress.parse("127.0.0.1", 9470)));
    try std.testing.expect(!isUnspecifiedAddress(try std.Io.net.IpAddress.parse("::1", 9470)));
    try std.testing.expectEqualStrings("::1", stripHostBrackets(" [::1] "));
    try std.testing.expectEqualStrings("localhost", stripHostBrackets("localhost"));
}

test "parseHostPort, isLoopbackHost, and looksLikeDirectAddress handle IPv4, IPv6, ports, and errors" {
    const p1 = try parseHostPort("127.0.0.1", 9470);
    try std.testing.expectEqualStrings("127.0.0.1", p1.host);
    try std.testing.expectEqual(@as(u16, 9470), p1.port);
    try std.testing.expect(!p1.has_explicit_port);

    const p2 = try parseHostPort("100.64.0.10:9500", 9470);
    try std.testing.expectEqualStrings("100.64.0.10", p2.host);
    try std.testing.expectEqual(@as(u16, 9500), p2.port);
    try std.testing.expect(p2.has_explicit_port);

    const p3 = try parseHostPort("[::1]:9471", 9470);
    try std.testing.expectEqualStrings("::1", p3.host);
    try std.testing.expectEqual(@as(u16, 9471), p3.port);
    try std.testing.expect(p3.has_explicit_port);

    const p4 = try parseHostPort("[::1]", 9470);
    try std.testing.expectEqualStrings("::1", p4.host);
    try std.testing.expectEqual(@as(u16, 9470), p4.port);
    try std.testing.expect(!p4.has_explicit_port);

    const p5 = try parseHostPort("::1", 9470);
    try std.testing.expectEqualStrings("::1", p5.host);
    try std.testing.expectEqual(@as(u16, 9470), p5.port);
    try std.testing.expect(!p5.has_explicit_port);

    const p6 = try parseHostPort(":9470", 9470);
    try std.testing.expectEqualStrings("", p6.host);
    try std.testing.expectEqual(@as(u16, 9470), p6.port);
    try std.testing.expect(p6.has_explicit_port);

    try std.testing.expectError(error.InvalidAddress, parseHostPort("   ", 9470));
    try std.testing.expectError(error.InvalidAddress, parseHostPort("[::1", 9470));
    try std.testing.expectError(error.InvalidAddress, parseHostPort("[]", 9470));
    try std.testing.expectError(error.InvalidAddress, parseHostPort("[::1]extra", 9470));
    try std.testing.expectError(error.InvalidPort, parseHostPort("127.0.0.1:0", 9470));
    try std.testing.expectError(error.InvalidPort, parseHostPort("127.0.0.1:70000", 9470));
    try std.testing.expectError(error.InvalidPort, parseHostPort("127.0.0.1:abc", 9470));
    try std.testing.expectError(error.InvalidPort, parseHostPort("127.0.0.1:", 9470));
    try std.testing.expectError(error.InvalidPort, parseHostPort("[::1]:0", 9470));

    try std.testing.expect(isLoopbackHost("127.0.0.1"));
    try std.testing.expect(isLoopbackHost("127.0.1.1"));
    try std.testing.expect(isLoopbackHost("localhost"));
    try std.testing.expect(isLoopbackHost("LOCALHOST"));
    try std.testing.expect(isLoopbackHost("::1"));
    try std.testing.expect(isLoopbackHost("[::1]"));
    try std.testing.expect(!isLoopbackHost("100.64.0.10"));
    try std.testing.expect(!isLoopbackHost("ubuntu-1"));

    try std.testing.expect(looksLikeDirectAddress("127.0.0.1"));
    try std.testing.expect(looksLikeDirectAddress("mac@127.0.0.1"));
    try std.testing.expect(looksLikeDirectAddress("ubuntu-1:9470"));
    try std.testing.expect(looksLikeDirectAddress("[::1]"));
    try std.testing.expect(looksLikeDirectAddress("localhost"));
    try std.testing.expect(!looksLikeDirectAddress("ubuntu-1"));
}

test "readExact returns ConnectionTimedOut on SO_RCVTIMEO without panicking and readExactDeadline blocks slowloris" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;

    // 1. SO_RCVTIMEO expiry must return error.ConnectionTimedOut cleanly (no errnoBug panic).
    {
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

        setRecvTimeout(s0.socket.handle, 40);
        var buf: [4]u8 = undefined;
        try std.testing.expectError(error.ConnectionTimedOut, readExact(io, s0, &buf));
    }

    // 2. readExactDeadline rejects slow-trickle sender even if individual bytes arrive frequently.
    {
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

        const trickle = try std.Thread.spawn(.{}, struct {
            fn run(peer: std.Io.net.Stream) void {
                defer peer.close(io);
                var i: usize = 0;
                while (i < 10) : (i += 1) {
                    writeAll(io, peer, "x") catch return;
                    time.sleepMs(io, 20);
                }
            }
        }.run, .{s1});
        defer trickle.join();

        var buf: [10]u8 = undefined;
        const deadline = time.nowMonotonicMs(io) + 70;
        try std.testing.expectError(error.ConnectionTimedOut, readExactDeadline(io, s0, &buf, deadline));
    }
}
