const std = @import("std");
const builtin = @import("builtin");
const stdx = @import("stdx");
const proto = @import("proto");

pub const ExitStatus = struct {
    exit_code: i32,
    signal: ?u8,
};

pub const ProcessHandle = struct {
    child: std.process.Child,
    pid: std.posix.pid_t,
    killed: std.atomic.Value(bool) = .init(false),
    kill_done: std.atomic.Value(bool) = .init(false),
};

pub fn spawn(io: std.Io, params: proto.rpc.ExecRunParams) !ProcessHandle {
    const child = try std.process.spawn(io, .{
        .argv = params.argv,
        .cwd = if (params.cwd) |p| .{ .path = p } else .inherit,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
        .pgid = 0,
    });
    const pid = child.id.?;
    return .{
        .child = child,
        .pid = pid,
    };
}

/// Terminates the entire child process group (`-pid`), escalating from SIGTERM to SIGKILL after 200ms.
pub fn killTree(
    io: std.Io,
    proc: *ProcessHandle,
    stop_flag: *const std.atomic.Value(bool),
) void {
    if (proc.killed.swap(true, .acq_rel)) return;

    std.posix.kill(-proc.pid, .TERM) catch {
        std.posix.kill(proc.pid, .TERM) catch {};
    };

    var waited_ms: u32 = 0;
    while (waited_ms < 200 and !stop_flag.load(.acquire)) : (waited_ms += 20) {
        stdx.time.sleepMs(io, 20);
    }

    std.posix.kill(-proc.pid, .KILL) catch {
        std.posix.kill(proc.pid, .KILL) catch {};
    };
    proc.kill_done.store(true, .release);
}

/// Non-blocking poll for child exit. Once reaped, clears `child.id` and closes remaining pipe handles.
pub fn tryWait(io: std.Io, proc: *ProcessHandle) !?ExitStatus {
    if (proc.child.id == null) {
        return .{ .exit_code = 124, .signal = null };
    }

    var status: if (builtin.link_libc) c_int else i32 = 0;
    while (true) {
        const rc = std.posix.system.waitpid(proc.pid, &status, std.posix.W.NOHANG);
        switch (std.posix.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return null;
                cleanupReaped(io, proc);
                return decodeStatus(@bitCast(status));
            },
            .INTR => continue,
            .CHILD => {
                cleanupReaped(io, proc);
                return .{ .exit_code = 1, .signal = null };
            },
            else => |err| return std.posix.unexpectedErrno(err),
        }
    }
}

pub fn deinit(io: std.Io, proc: *ProcessHandle) void {
    if (proc.child.id != null) {
        const always_false: std.atomic.Value(bool) = .init(false);
        killTree(io, proc, &always_false);
        _ = proc.child.wait(io) catch {};
    }
    closePipes(io, &proc.child);
}

fn cleanupReaped(io: std.Io, proc: *ProcessHandle) void {
    closePipes(io, &proc.child);
    proc.child.id = null;
}

fn closePipes(io: std.Io, child: *std.process.Child) void {
    if (child.stdin) |f| {
        f.close(io);
        child.stdin = null;
    }
    if (child.stdout) |f| {
        f.close(io);
        child.stdout = null;
    }
    if (child.stderr) |f| {
        f.close(io);
        child.stderr = null;
    }
}

fn decodeStatus(status: u32) ExitStatus {
    if (std.posix.W.IFEXITED(status)) {
        return .{
            .exit_code = @intCast(std.posix.W.EXITSTATUS(status)),
            .signal = null,
        };
    }
    if (std.posix.W.IFSIGNALED(status)) {
        const sig = std.posix.W.TERMSIG(status);
        const sig_num: u8 = @intCast(@min(@backingInt(sig), 255));
        return .{
            .exit_code = 128 + @as(i32, sig_num),
            .signal = sig_num,
        };
    }
    return .{ .exit_code = 1, .signal = null };
}
