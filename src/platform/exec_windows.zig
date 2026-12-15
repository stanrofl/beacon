const std = @import("std");
const proto = @import("proto");
const windows = std.os.windows;

pub const ExitStatus = struct {
    exit_code: i32,
    signal: ?u8,
};

const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x00002000;
const JobObjectExtendedLimitInformationClass: c_int = 9;
const WAIT_OBJECT_0: u32 = 0;

const IoCounters = extern struct {
    ReadOperationCount: u64 = 0,
    WriteOperationCount: u64 = 0,
    OtherOperationCount: u64 = 0,
    ReadTransferCount: u64 = 0,
    WriteTransferCount: u64 = 0,
    OtherTransferCount: u64 = 0,
};

const JobObjectBasicLimitInformation = extern struct {
    PerProcessUserTimeLimit: i64 = 0,
    PerJobUserTimeLimit: i64 = 0,
    LimitFlags: u32 = 0,
    MinimumWorkingSetSize: usize = 0,
    MaximumWorkingSetSize: usize = 0,
    ActiveProcessLimit: u32 = 0,
    Affinity: usize = 0,
    PriorityClass: u32 = 0,
    SchedulingClass: u32 = 0,
};

const JobObjectExtendedLimitInformation = extern struct {
    BasicLimitInformation: JobObjectBasicLimitInformation = .{},
    IoInfo: IoCounters = .{},
    ProcessMemoryLimit: usize = 0,
    JobMemoryLimit: usize = 0,
    PeakProcessMemoryUsed: usize = 0,
    PeakJobMemoryUsed: usize = 0,
};

comptime {
    std.debug.assert(@sizeOf(JobObjectExtendedLimitInformation) == 144);
}

extern "kernel32" fn CreateJobObjectW(lpJobAttributes: ?*anyopaque, lpName: ?[*:0]const u16) callconv(.winapi) ?windows.HANDLE;
extern "kernel32" fn SetInformationJobObject(
    hJob: windows.HANDLE,
    JobObjectInformationClass: c_int,
    lpJobObjectInformation: *const anyopaque,
    cbJobObjectInformationLength: u32,
) callconv(.winapi) i32;
extern "kernel32" fn AssignProcessToJobObject(hJob: windows.HANDLE, hProcess: windows.HANDLE) callconv(.winapi) i32;
extern "kernel32" fn TerminateJobObject(hJob: windows.HANDLE, uExitCode: u32) callconv(.winapi) i32;
extern "kernel32" fn TerminateProcess(hProcess: windows.HANDLE, uExitCode: u32) callconv(.winapi) i32;
extern "kernel32" fn GetExitCodeProcess(hProcess: windows.HANDLE, lpExitCode: *u32) callconv(.winapi) i32;
extern "kernel32" fn ResumeThread(hThread: windows.HANDLE) callconv(.winapi) u32;
extern "kernel32" fn WaitForSingleObject(hHandle: windows.HANDLE, dwMilliseconds: u32) callconv(.winapi) u32;

pub const ProcessHandle = struct {
    child: std.process.Child,
    process_handle: windows.HANDLE,
    job: ?windows.HANDLE,
    killed: std.atomic.Value(bool) = .init(false),
    kill_done: std.atomic.Value(bool) = .init(false),
};

pub fn spawn(io: std.Io, params: proto.rpc.ExecRunParams) !ProcessHandle {
    var child = try std.process.spawn(io, .{
        .argv = params.argv,
        .cwd = if (params.cwd) |p| .{ .path = p } else .inherit,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
        .start_suspended = true,
        .create_no_window = true,
    });
    errdefer child.kill(io);
    const process_handle = child.id.?;

    const job = CreateJobObjectW(null, null) orelse return error.JobObjectCreateFailed;
    errdefer windows.CloseHandle(job);

    var info: JobObjectExtendedLimitInformation = .{
        .BasicLimitInformation = .{
            .LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        },
    };
    if (SetInformationJobObject(
        job,
        JobObjectExtendedLimitInformationClass,
        &info,
        @sizeOf(JobObjectExtendedLimitInformation),
    ) == 0) {
        return error.JobObjectConfigureFailed;
    }
    if (AssignProcessToJobObject(job, process_handle) == 0) {
        return error.JobObjectAssignFailed;
    }

    if (ResumeThread(child.thread_handle) == std.math.maxInt(u32)) {
        return error.ResumeThreadFailed;
    }

    return .{
        .child = child,
        .process_handle = process_handle,
        .job = job,
    };
}

/// Terminates the child job (or process handle if job assignment failed) without mutating
/// `proc.child` or closing pipe handles while reader threads are active.
pub fn killTree(
    io: std.Io,
    proc: *ProcessHandle,
    stop_flag: *const std.atomic.Value(bool),
) void {
    _ = io;
    _ = stop_flag;
    if (proc.killed.swap(true, .acq_rel)) return;

    if (proc.job) |j| {
        _ = TerminateJobObject(j, 124);
    } else {
        _ = TerminateProcess(proc.process_handle, 124);
    }
    proc.kill_done.store(true, .release);
}

pub fn tryWait(io: std.Io, proc: *ProcessHandle) !?ExitStatus {
    const handle = proc.child.id orelse {
        return .{ .exit_code = 124, .signal = null };
    };
    if (WaitForSingleObject(handle, 0) != WAIT_OBJECT_0) {
        return null;
    }

    // Query full 32-bit Windows exit code before `child.wait` closes the handle and truncates to `u8`.
    var raw_exit_code: u32 = 0;
    const got_raw = GetExitCodeProcess(handle, &raw_exit_code) != 0;
    const term = try proc.child.wait(io);
    if (got_raw) {
        return .{ .exit_code = @bitCast(raw_exit_code), .signal = null };
    }
    return switch (term) {
        .exited => |code| .{ .exit_code = @intCast(code), .signal = null },
        else => .{ .exit_code = 1, .signal = null },
    };
}

pub fn deinit(io: std.Io, proc: *ProcessHandle) void {
    if (proc.child.id != null) {
        const always_false: std.atomic.Value(bool) = .init(false);
        killTree(io, proc, &always_false);
        if (proc.child.id != null) {
            _ = proc.child.wait(io) catch {};
        }
    }
    if (proc.job) |j| {
        windows.CloseHandle(j);
        proc.job = null;
    }
}
