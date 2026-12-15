const std = @import("std");
const builtin = @import("builtin");
const stdx = @import("stdx");
const proto = @import("proto");

pub const chunk_size: usize = 8 * 1024;

const os_exec = switch (builtin.os.tag) {
    .linux, .macos => @import("exec_unix.zig"),
    .windows => @import("exec_windows.zig"),
    else => @compileError("Unsupported OS for Beacon exec runner"),
};

pub const FrameSink = proto.frame.FrameSink;

fn isCanceled(cancel_flag: ?*const std.atomic.Value(bool)) bool {
    return if (cancel_flag) |flag| flag.load(.acquire) else false;
}

/// Cancelable reader task used on Windows to detect remote peer disconnect (`Ctrl+C`)
/// on an RPC stream where no further request bytes are expected.
fn watchPeerReadClose(
    io: std.Io,
    stream: std.Io.net.Stream,
    disconnected: *std.atomic.Value(bool),
) std.Io.Cancelable!void {
    var sink_buf: [1]u8 = undefined;
    var iov = [_][]u8{&sink_buf};
    while (true) {
        const n = stream.read(io, &iov) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => {
                disconnected.store(true, .release);
                return;
            },
        };
        if (n == 0) {
            disconnected.store(true, .release);
            return;
        }
    }
}

/// Spawns `params.argv`, streams stdout and stderr chunks concurrently, enforces `timeout_sec`,
/// and tears down the entire process tree if the timeout expires, `cancel_flag` is set,
/// or the peer disconnects.
pub fn runStreaming(
    io: std.Io,
    params: proto.rpc.ExecRunParams,
    sink: *FrameSink,
    peer_handle: std.Io.net.Socket.Handle,
    cancel_flag: ?*const std.atomic.Value(bool),
) !proto.rpc.ExecStreamEnd {
    const start_ms = stdx.time.nowMonotonicMs(io);
    const timeout_ms: ?u64 = if (params.timeout_sec > 0) @as(u64, params.timeout_sec) * 1000 else null;

    var proc = try os_exec.spawn(io, params);
    defer os_exec.deinit(io, &proc);

    var timed_out: std.atomic.Value(bool) = .init(false);
    var watchdog_stop: std.atomic.Value(bool) = .init(false);
    var peer_disconnected: std.atomic.Value(bool) = .init(false);
    const never_stop: std.atomic.Value(bool) = .init(false);

    var peer_watch_group: std.Io.Group = .init;
    defer peer_watch_group.cancel(io);
    if (builtin.os.tag == .windows) {
        peer_watch_group.concurrent(io, watchPeerReadClose, .{ io, sink.stream, &peer_disconnected }) catch {};
    }

    const PipeCtx = struct {
        io: std.Io,
        file: std.Io.File,
        stream_id: proto.rpc.StreamId,
        sink: *FrameSink,
        kill_done: *const std.atomic.Value(bool),
    };

    const WatchdogCtx = struct {
        io: std.Io,
        proc: *os_exec.ProcessHandle,
        sink: *FrameSink,
        peer_handle: std.Io.net.Socket.Handle,
        peer_disconnected: *const std.atomic.Value(bool),
        start_ms: u64,
        timeout_ms: ?u64,
        timed_out: *std.atomic.Value(bool),
        stop_flag: *const std.atomic.Value(bool),
        cancel_flag: ?*const std.atomic.Value(bool),
    };

    const readPipeFn = struct {
        fn run(ctx: PipeCtx) void {
            var buf: [1 + chunk_size]u8 = undefined;
            buf[0] = ctx.stream_id.toByte();
            while (true) {
                if (builtin.os.tag != .windows) {
                    if (ctx.kill_done.load(.acquire)) break;
                    var pfds = [_]std.posix.pollfd{.{
                        .fd = ctx.file.handle,
                        .events = std.posix.POLL.IN,
                        .revents = 0,
                    }};
                    const ready = std.posix.poll(&pfds, 100) catch break;
                    if (ready == 0) continue;
                }
                const n = ctx.file.readStreaming(ctx.io, &.{buf[1..]}) catch break;
                if (n == 0) break;
                if (!ctx.sink.sendRawChunk(buf[0 .. 1 + n])) break;
            }
        }
    }.run;

    const watchdogFn = struct {
        fn run(ctx: WatchdogCtx) void {
            while (!ctx.stop_flag.load(.acquire)) {
                const elapsed = stdx.time.nowMonotonicMs(ctx.io) -| ctx.start_ms;
                const hit_timeout = if (ctx.timeout_ms) |limit| elapsed >= limit else false;
                const canceled = isCanceled(ctx.cancel_flag);
                const disconnected = ctx.sink.write_failed.load(.acquire) or
                    ctx.peer_disconnected.load(.acquire) or
                    stdx.net.isPeerDisconnected(ctx.peer_handle);

                if (hit_timeout) {
                    ctx.timed_out.store(true, .release);
                    os_exec.killTree(ctx.io, ctx.proc, ctx.stop_flag);
                    return;
                }
                if (disconnected or canceled) {
                    ctx.sink.write_failed.store(true, .release);
                    os_exec.killTree(ctx.io, ctx.proc, ctx.stop_flag);
                    return;
                }
                stdx.time.sleepMs(ctx.io, 50);
            }
        }
    }.run;

    const stdout_file = proc.child.stdout.?;
    const stderr_file = proc.child.stderr.?;

    var stdout_thread: ?std.Thread = null;
    var stderr_thread: ?std.Thread = null;
    var watchdog_thread: ?std.Thread = null;
    errdefer {
        os_exec.killTree(io, &proc, &never_stop);
        if (stdout_thread) |t| t.join();
        if (stderr_thread) |t| t.join();
        watchdog_stop.store(true, .release);
        if (watchdog_thread) |t| t.join();
    }

    watchdog_thread = try std.Thread.spawn(.{}, watchdogFn, .{WatchdogCtx{
        .io = io,
        .proc = &proc,
        .sink = sink,
        .peer_handle = peer_handle,
        .peer_disconnected = &peer_disconnected,
        .start_ms = start_ms,
        .timeout_ms = timeout_ms,
        .timed_out = &timed_out,
        .stop_flag = &watchdog_stop,
        .cancel_flag = cancel_flag,
    }});

    stdout_thread = try std.Thread.spawn(.{}, readPipeFn, .{PipeCtx{
        .io = io,
        .file = stdout_file,
        .stream_id = .stdout,
        .sink = sink,
        .kill_done = &proc.kill_done,
    }});

    stderr_thread = try std.Thread.spawn(.{}, readPipeFn, .{PipeCtx{
        .io = io,
        .file = stderr_file,
        .stream_id = .stderr,
        .sink = sink,
        .kill_done = &proc.kill_done,
    }});

    if (stdout_thread) |t| {
        t.join();
        stdout_thread = null;
    }
    if (stderr_thread) |t| {
        t.join();
        stderr_thread = null;
    }

    watchdog_stop.store(true, .release);
    if (watchdog_thread) |t| {
        t.join();
        watchdog_thread = null;
    }

    // Phase B: pipes are closed; wait until process exits while still honoring timeout/disconnect/shutdown.
    var exit_status: os_exec.ExitStatus = undefined;
    while (true) {
        if (try os_exec.tryWait(io, &proc)) |st| {
            exit_status = st;
            break;
        }
        const elapsed = stdx.time.nowMonotonicMs(io) -| start_ms;
        if (timeout_ms) |limit| {
            if (elapsed >= limit) {
                timed_out.store(true, .release);
                os_exec.killTree(io, &proc, &never_stop);
            }
        }
        if (sink.write_failed.load(.acquire) or
            peer_disconnected.load(.acquire) or
            isCanceled(cancel_flag) or
            stdx.net.isPeerDisconnected(peer_handle))
        {
            sink.write_failed.store(true, .release);
            os_exec.killTree(io, &proc, &never_stop);
        }
        stdx.time.sleepMs(io, 20);
    }

    const duration_ms = stdx.time.nowMonotonicMs(io) -| start_ms;
    return .{
        .exit_code = exit_status.exit_code,
        .duration_ms = duration_ms,
        .timed_out = timed_out.load(.acquire),
        .signal = exit_status.signal,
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

test "exec streams concurrent stdout and stderr over 100 KiB without deadlock" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    var arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    const pair = try makeTestStreamPair();
    const server_stream = pair[0];
    const client_stream = pair[1];
    defer server_stream.close(io);
    defer client_stream.close(io);

    const Collector = struct {
        stdout_bytes: usize = 0,
        stderr_bytes: usize = 0,
    };
    var col: Collector = .{};

    const reader_thread = try std.Thread.spawn(.{}, struct {
        fn run(stream: std.Io.net.Stream, alloc: std.mem.Allocator, out: *Collector) void {
            while (true) {
                const f = proto.frame.readFrameAlloc(io, stream, alloc) catch break;
                if (f.header.frame_type == .stream_chunk) {
                    const chunk = proto.rpc.decodeStreamChunk(f.payload) catch break;
                    switch (chunk.stream) {
                        .stdout => out.stdout_bytes += chunk.data.len,
                        .stderr => out.stderr_bytes += chunk.data.len,
                    }
                } else if (f.header.frame_type == .stream_end) {
                    break;
                }
            }
        }
    }.run, .{ client_stream, arena, &col });

    var sink = FrameSink.init(io, server_stream, 1);
    const params: proto.rpc.ExecRunParams = .{
        .argv = &.{
            "/bin/sh",
            "-c",
            // Write >120 KiB to stderr first, then >120 KiB to stdout; sequential reading would deadlock.
            "dd if=/dev/zero bs=1024 count=120 2>/dev/null | tr '\\0' 'e' >&2; dd if=/dev/zero bs=1024 count=120 2>/dev/null | tr '\\0' 'o'",
        },
        .timeout_sec = 10,
    };
    const res = try runStreaming(io, params, &sink, server_stream.socket.handle, null);
    const end_json = try proto.rpc.encodeJsonAlloc(arena, res);
    try proto.frame.writeFrame(io, server_stream, .stream_end, 1, end_json);
    reader_thread.join();

    try std.testing.expect(!res.timed_out);
    try std.testing.expectEqual(@as(i32, 0), res.exit_code);
    try std.testing.expectEqual(@as(usize, 120 * 1024), col.stderr_bytes);
    try std.testing.expectEqual(@as(usize, 120 * 1024), col.stdout_bytes);
}

test "exec honors cwd and propagates non-zero exit code" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    var arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    const pair = try makeTestStreamPair();
    const server_stream = pair[0];
    const client_stream = pair[1];
    defer server_stream.close(io);
    defer client_stream.close(io);

    var stdout_buf: std.ArrayList(u8) = .empty;
    const reader_thread = try std.Thread.spawn(.{}, struct {
        fn run(stream: std.Io.net.Stream, alloc: std.mem.Allocator, out: *std.ArrayList(u8)) void {
            while (true) {
                const f = proto.frame.readFrameAlloc(io, stream, alloc) catch break;
                if (f.header.frame_type == .stream_chunk) {
                    const chunk = proto.rpc.decodeStreamChunk(f.payload) catch break;
                    if (chunk.stream == .stdout) {
                        out.appendSlice(alloc, chunk.data) catch break;
                    }
                } else if (f.header.frame_type == .stream_end) {
                    break;
                }
            }
        }
    }.run, .{ client_stream, arena, &stdout_buf });

    var sink = FrameSink.init(io, server_stream, 1);
    const params: proto.rpc.ExecRunParams = .{
        .argv = &.{ "/bin/sh", "-c", "pwd && exit 42" },
        .cwd = "/tmp",
        .timeout_sec = 5,
    };
    const res = try runStreaming(io, params, &sink, server_stream.socket.handle, null);
    try proto.frame.writeFrame(io, server_stream, .stream_end, 1, "{}");
    reader_thread.join();

    try std.testing.expectEqual(@as(i32, 42), res.exit_code);
    try std.testing.expect(std.mem.find(u8, stdout_buf.items, "tmp") != null);
}

test "exec timeout kills entire process group including grandchild" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    var arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    const pair = try makeTestStreamPair();
    const server_stream = pair[0];
    const client_stream = pair[1];
    defer server_stream.close(io);
    defer client_stream.close(io);

    var stdout_buf: std.ArrayList(u8) = .empty;
    const reader_thread = try std.Thread.spawn(.{}, struct {
        fn run(stream: std.Io.net.Stream, alloc: std.mem.Allocator, out: *std.ArrayList(u8)) void {
            while (true) {
                const f = proto.frame.readFrameAlloc(io, stream, alloc) catch break;
                if (f.header.frame_type == .stream_chunk) {
                    const chunk = proto.rpc.decodeStreamChunk(f.payload) catch break;
                    if (chunk.stream == .stdout) {
                        out.appendSlice(alloc, chunk.data) catch break;
                    }
                } else if (f.header.frame_type == .stream_end) {
                    break;
                }
            }
        }
    }.run, .{ client_stream, arena, &stdout_buf });

    var sink = FrameSink.init(io, server_stream, 1);
    const params: proto.rpc.ExecRunParams = .{
        .argv = &.{ "/bin/sh", "-c", "/bin/sleep 30 & echo $!; wait" },
        .timeout_sec = 1,
    };
    const res = try runStreaming(io, params, &sink, server_stream.socket.handle, null);
    try proto.frame.writeFrame(io, server_stream, .stream_end, 1, "{}");
    reader_thread.join();

    try std.testing.expect(res.timed_out);
    const trimmed = std.mem.trim(u8, stdout_buf.items, " \t\r\n");
    const grandchild_pid = try std.fmt.parseInt(std.posix.pid_t, trimmed, 10);

    // Give kernel a brief moment to clean up process table entry, then verify grandchild is gone.
    stdx.time.sleepMs(io, 50);
    try std.testing.expectError(error.ProcessNotFound, std.posix.kill(grandchild_pid, @fromBackingInt(0)));
}

test "exec cancel_flag tears down long-running child process group promptly" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    var arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    const pair = try makeTestStreamPair();
    const server_stream = pair[0];
    const client_stream = pair[1];
    defer server_stream.close(io);
    defer client_stream.close(io);

    var cancel_flag: std.atomic.Value(bool) = .init(false);
    var stdout_buf: std.ArrayList(u8) = .empty;
    const reader_thread = try std.Thread.spawn(.{}, struct {
        fn run(
            stream: std.Io.net.Stream,
            alloc: std.mem.Allocator,
            out: *std.ArrayList(u8),
            cancel: *std.atomic.Value(bool),
        ) void {
            while (true) {
                const f = proto.frame.readFrameAlloc(io, stream, alloc) catch break;
                if (f.header.frame_type == .stream_chunk) {
                    const chunk = proto.rpc.decodeStreamChunk(f.payload) catch break;
                    if (chunk.stream == .stdout) {
                        out.appendSlice(alloc, chunk.data) catch break;
                        // Trigger daemon shutdown cancel as soon as grandchild PID is received.
                        if (std.mem.findScalar(u8, out.items, '\n') != null) {
                            cancel.store(true, .release);
                        }
                    }
                } else if (f.header.frame_type == .stream_end) {
                    break;
                }
            }
        }
    }.run, .{ client_stream, arena, &stdout_buf, &cancel_flag });

    var sink = FrameSink.init(io, server_stream, 1);
    const start_ms = stdx.time.nowMonotonicMs(io);
    const params: proto.rpc.ExecRunParams = .{
        .argv = &.{ "/bin/sh", "-c", "/bin/sleep 30 & echo $!; wait" },
        .timeout_sec = 0,
    };
    _ = try runStreaming(io, params, &sink, server_stream.socket.handle, &cancel_flag);
    server_stream.shutdown(io, .both) catch {};
    reader_thread.join();

    const elapsed = stdx.time.nowMonotonicMs(io) -| start_ms;
    try std.testing.expect(elapsed < 2000);
    const trimmed = std.mem.trim(u8, stdout_buf.items, " \t\r\n");
    const grandchild_pid = try std.fmt.parseInt(std.posix.pid_t, trimmed, 10);
    stdx.time.sleepMs(io, 50);
    try std.testing.expectError(error.ProcessNotFound, std.posix.kill(grandchild_pid, @fromBackingInt(0)));
}
