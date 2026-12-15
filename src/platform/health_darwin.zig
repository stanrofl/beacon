const std = @import("std");
const builtin = @import("builtin");
const stdx = @import("stdx");
const proto = @import("proto");
const health = @import("health.zig");

const HOST_CPU_LOAD_INFO: c_int = 3;
const HOST_VM_INFO64: c_int = 4;
const KERN_SUCCESS: c_int = 0;

const VmStatistics64 = extern struct {
    free_count: u32,
    active_count: u32,
    inactive_count: u32,
    wire_count: u32,
    zero_fill_count: u64,
    reactivations: u64,
    pageins: u64,
    pageouts: u64,
    faults: u64,
    cow_faults: u64,
    lookups: u64,
    hits: u64,
    purges: u64,
    purgeable_count: u32,
    speculative_count: u32,
    decompressions: u64,
    compressions: u64,
    swapins: u64,
    swapouts: u64,
    compressor_page_count: u32,
    throttled_count: u32,
    external_page_count: u32,
    internal_page_count: u32,
    total_uncompressed_pages_in_compressor: u64,
};

const DarwinStatfs = extern struct {
    f_bsize: u32,
    f_iosize: i32,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_fsid: [2]i32,
    f_owner: u32,
    f_type: u32,
    f_flags: u32,
    f_fssubtype: u32,
    f_fstypename: [16]u8,
    f_mntonname: [1024]u8,
    f_mntfromname: [1024]u8,
    f_flags_ext: u32,
    f_reserved: [7]u32,
};

extern "c" fn mach_host_self() u32;
extern "c" fn host_statistics(host_priv: u32, flavor: c_int, host_info_out: [*]u32, count: *u32) c_int;
extern "c" fn host_statistics64(host_priv: u32, flavor: c_int, host_info_out: *VmStatistics64, count: *u32) c_int;
extern "c" fn sysctlbyname(name: [*:0]const u8, oldp: ?*anyopaque, oldlenp: ?*usize, newp: ?*anyopaque, newlen: usize) c_int;

const darwin_statfs = if (builtin.cpu.arch == .x86_64)
    @extern(*const fn ([*:0]const u8, *DarwinStatfs) callconv(.c) c_int, .{ .name = "statfs$INODE64", .library_name = "c" })
else
    @extern(*const fn ([*:0]const u8, *DarwinStatfs) callconv(.c) c_int, .{ .name = "statfs", .library_name = "c" });

pub fn readCpuTicks(io: std.Io) !health.CpuTicks {
    _ = io;
    var ticks: [4]u32 = @splat(0);
    var count: u32 = 4;
    const host = mach_host_self();
    defer _ = std.c.mach_port_deallocate(std.c.mach_task_self(), host);
    if (host_statistics(host, HOST_CPU_LOAD_INFO, &ticks, &count) != KERN_SUCCESS) {
        return error.MachHostStatsFailed;
    }
    const user: u64 = ticks[0];
    const system: u64 = ticks[1];
    const idle: u64 = ticks[2];
    const nice: u64 = ticks[3];
    const active = user + system + nice;
    return .{
        .active = active,
        .total = active + idle,
    };
}

pub fn collectSnapshot(io: std.Io, arena: std.mem.Allocator) !health.StaticSnapshot {
    // 1. Hostname
    var host_buf: [256]u8 = @splat(0);
    var host_len: usize = host_buf.len;
    const hostname = if (sysctlbyname("kern.hostname", &host_buf, &host_len, null, 0) == 0 and host_len > 0) blk: {
        const raw = host_buf[0..host_len];
        const trimmed = std.mem.sliceTo(raw, 0);
        break :blk try arena.dupe(u8, if (trimmed.len > 0) trimmed else "macos-node");
    } else try arena.dupe(u8, "macos-node");

    // 2. Uptime
    var boot_tv: std.c.timeval = undefined;
    var tv_len: usize = @sizeOf(std.c.timeval);
    var uptime_sec: u64 = 0;
    if (sysctlbyname("kern.boottime", &boot_tv, &tv_len, null, 0) == 0) {
        const now_sec = stdx.time.nowUnixSec(io);
        if (now_sec > boot_tv.sec) {
            uptime_sec = @intCast(now_sec - boot_tv.sec);
        }
    }

    // 3. Memory
    var mem_total: u64 = 0;
    var mem_total_len: usize = @sizeOf(u64);
    if (sysctlbyname("hw.memsize", &mem_total, &mem_total_len, null, 0) != 0) {
        return error.SysctlMemsizeFailed;
    }

    var page_size: u64 = 4096;
    var page_size_len: usize = @sizeOf(u64);
    _ = sysctlbyname("hw.pagesize", &page_size, &page_size_len, null, 0);

    var vm_stats: VmStatistics64 = std.mem.zeroes(VmStatistics64);
    var vm_count: u32 = @sizeOf(VmStatistics64) / @sizeOf(u32);
    var mem_used: u64 = 0;
    {
        const host = mach_host_self();
        defer _ = std.c.mach_port_deallocate(std.c.mach_task_self(), host);
        if (host_statistics64(host, HOST_VM_INFO64, &vm_stats, &vm_count) == KERN_SUCCESS) {
            const active_internal = vm_stats.internal_page_count -| vm_stats.purgeable_count;
            const used_pages: u64 = @as(u64, active_internal) +
                @as(u64, vm_stats.wire_count) +
                @as(u64, vm_stats.compressor_page_count);
            mem_used = @min(used_pages *| page_size, mem_total);
        }
    }

    // 4. Root disk
    var sfs: DarwinStatfs = std.mem.zeroes(DarwinStatfs);
    var disks = try arena.alloc(proto.rpc.DiskUsage, 1);
    if (darwin_statfs("/", &sfs) == 0) {
        const bsize: u64 = sfs.f_bsize;
        const total_bytes = sfs.f_blocks *| bsize;
        const avail_bytes = sfs.f_bavail *| bsize;
        disks[0] = .{
            .mount = "/",
            .used_bytes = total_bytes -| avail_bytes,
            .total_bytes = total_bytes,
        };
    } else {
        disks[0] = .{
            .mount = "/",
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

extern "c" fn mach_port_get_refs(task: u32, name: u32, right: u32, refs: *u32) c_int;

test "macOS readCpuTicks and collectSnapshot do not leak Mach host port send-right urefs" {
    if (builtin.os.tag != .macos) return error.SkipZigTest;
    var arena_impl: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_impl.deinit();
    const io = std.testing.io;

    const host = mach_host_self();
    defer _ = std.c.mach_port_deallocate(std.c.mach_task_self(), host);

    var refs_before: u32 = 0;
    try std.testing.expectEqual(KERN_SUCCESS, mach_port_get_refs(std.c.mach_task_self(), host, 0, &refs_before));

    for (0..20) |_| {
        _ = try readCpuTicks(io);
    }
    _ = try collectSnapshot(io, arena_impl.allocator());

    var refs_after: u32 = 0;
    try std.testing.expectEqual(KERN_SUCCESS, mach_port_get_refs(std.c.mach_task_self(), host, 0, &refs_after));
    try std.testing.expectEqual(refs_before, refs_after);
}
