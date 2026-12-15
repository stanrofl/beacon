const std = @import("std");
const proto = @import("proto");
const health = @import("health.zig");

const FileTime = extern struct {
    dwLowDateTime: u32,
    dwHighDateTime: u32,

    fn toU64(self: FileTime) u64 {
        return (@as(u64, self.dwHighDateTime) << 32) | @as(u64, self.dwLowDateTime);
    }
};

const MemoryStatusEx = extern struct {
    dwLength: u32 = @sizeOf(MemoryStatusEx),
    dwMemoryLoad: u32 = 0,
    ullTotalPhys: u64 = 0,
    ullAvailPhys: u64 = 0,
    ullTotalPageFile: u64 = 0,
    ullAvailPageFile: u64 = 0,
    ullTotalVirtual: u64 = 0,
    ullAvailVirtual: u64 = 0,
    ullAvailExtendedVirtual: u64 = 0,
};

const ComputerNameDnsHostname: c_int = 1;

extern "kernel32" fn GetTickCount64() callconv(.winapi) u64;
extern "kernel32" fn GlobalMemoryStatusEx(lpBuffer: *MemoryStatusEx) callconv(.winapi) i32;
extern "kernel32" fn GetSystemTimes(lpIdleTime: ?*FileTime, lpKernelTime: ?*FileTime, lpUserTime: ?*FileTime) callconv(.winapi) i32;
extern "kernel32" fn GetDiskFreeSpaceExW(
    lpDirectoryName: ?[*:0]const u16,
    lpFreeBytesAvailableToCaller: ?*u64,
    lpTotalNumberOfBytes: ?*u64,
    lpTotalNumberOfFreeBytes: ?*u64,
) callconv(.winapi) i32;
extern "kernel32" fn GetComputerNameExW(NameType: c_int, lpBuffer: [*]u16, nSize: *u32) callconv(.winapi) i32;
extern "kernel32" fn GetComputerNameW(lpBuffer: [*]u16, nSize: *u32) callconv(.winapi) i32;
extern "kernel32" fn GetSystemWindowsDirectoryW(lpBuffer: [*]u16, uSize: u32) callconv(.winapi) u32;

pub fn readCpuTicks(io: std.Io) !health.CpuTicks {
    _ = io;
    var idle: FileTime = undefined;
    var kernel: FileTime = undefined;
    var user: FileTime = undefined;
    if (GetSystemTimes(&idle, &kernel, &user) == 0) {
        return error.GetSystemTimesFailed;
    }
    const idle_u = idle.toU64();
    const total = kernel.toU64() + user.toU64();
    return .{
        .active = total -| idle_u,
        .total = total,
    };
}

pub fn collectSnapshot(io: std.Io, arena: std.mem.Allocator) !health.StaticSnapshot {
    _ = io;

    // 1. Hostname (prefer DNS hostname over 15-char NetBIOS name)
    var wname: [256]u16 = undefined;
    var wlen: u32 = wname.len;
    const hostname = if (GetComputerNameExW(ComputerNameDnsHostname, &wname, &wlen) != 0 and wlen > 0)
        std.unicode.utf16LeToUtf8Alloc(arena, wname[0..wlen]) catch try arena.dupe(u8, "windows-node")
    else blk: {
        wlen = wname.len;
        if (GetComputerNameW(&wname, &wlen) != 0 and wlen > 0) {
            break :blk std.unicode.utf16LeToUtf8Alloc(arena, wname[0..wlen]) catch try arena.dupe(u8, "windows-node");
        }
        break :blk try arena.dupe(u8, "windows-node");
    };

    // 2. Uptime
    const uptime_sec = GetTickCount64() / 1000;

    // 3. Memory
    var mem_status: MemoryStatusEx = .{};
    var mem_total: u64 = 0;
    var mem_used: u64 = 0;
    if (GlobalMemoryStatusEx(&mem_status) != 0) {
        mem_total = mem_status.ullTotalPhys;
        mem_used = mem_status.ullTotalPhys -| mem_status.ullAvailPhys;
    }

    // 4. System drive (detected from Windows directory, fallback to C:\)
    var free_avail: u64 = 0;
    var total_bytes: u64 = 0;
    var total_free: u64 = 0;
    var drive_w_buf: [4:0]u16 = .{ 'C', ':', '\\', 0 };
    var mount_label: []const u8 = "C:\\";
    var sys_dir_w: [260]u16 = undefined;
    const sys_dir_len = GetSystemWindowsDirectoryW(&sys_dir_w, sys_dir_w.len);
    if (sys_dir_len >= 3 and sys_dir_w[1] == ':' and (sys_dir_w[2] == '\\' or sys_dir_w[2] == '/') and sys_dir_w[0] < 128) {
        const drive_ch: u8 = @intCast(sys_dir_w[0]);
        if (std.ascii.isAlphabetic(drive_ch)) {
            drive_w_buf[0] = sys_dir_w[0];
            mount_label = try std.fmt.allocPrint(arena, "{c}:\\", .{drive_ch});
        }
    }
    var disks = try arena.alloc(proto.rpc.DiskUsage, 1);
    if (GetDiskFreeSpaceExW(&drive_w_buf, &free_avail, &total_bytes, &total_free) != 0) {
        disks[0] = .{
            .mount = mount_label,
            .used_bytes = total_bytes -| total_free,
            .total_bytes = total_bytes,
        };
    } else {
        disks[0] = .{
            .mount = mount_label,
            .used_bytes = 0,
            .total_bytes = 0,
        };
    }

    return .{
        .hostname = hostname,
        .uptime_sec = uptime_sec,
        .mem_used_bytes = mem_used,
        .mem_total_bytes = mem_total,
        .disks = disks,
    };
}
