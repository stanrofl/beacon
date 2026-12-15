const std = @import("std");
const proto = @import("proto");
const health = @import("health.zig");

const LinuxStatfs = extern struct {
    f_type: usize,
    f_bsize: usize,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_fsid: [2]i32,
    f_namelen: usize,
    f_frsize: usize,
    f_flags: usize,
    f_spare: [4]usize,
};

fn readProcFile(io: std.Io, path: []const u8, buf: []u8) ![]const u8 {
    var file = try std.Io.Dir.openFileAbsolute(io, path, .{});
    defer file.close(io);
    var reader = file.reader(io, &.{});
    const n = reader.interface.readSliceShort(buf) catch |err| switch (err) {
        error.ReadFailed => return reader.err.?,
    };
    return buf[0..n];
}

pub fn readCpuTicks(io: std.Io) !health.CpuTicks {
    var buf: [4096]u8 = undefined;
    const text = try readProcFile(io, "/proc/stat", &buf);
    return parseProcStat(text);
}

fn parseProcStat(text: []const u8) !health.CpuTicks {
    var lines = std.mem.splitScalar(u8, text, '\n');
    const first = lines.next() orelse return error.InvalidProcStat;
    if (!std.mem.startsWith(u8, first, "cpu ")) return error.InvalidProcStat;

    var tokens = std.mem.tokenizeScalar(u8, first[4..], ' ');
    var fields: [8]u64 = @splat(0);
    var count: usize = 0;
    while (tokens.next()) |tok| {
        if (count >= fields.len) break;
        fields[count] = std.fmt.parseInt(u64, tok, 10) catch 0;
        count += 1;
    }
    if (count < 4) return error.InvalidProcStat;

    const total = fields[0] + fields[1] + fields[2] + fields[3] + fields[4] + fields[5] + fields[6] + fields[7];
    const idle_all = fields[3] + fields[4];
    return .{
        .active = total -| idle_all,
        .total = total,
    };
}

fn parseMeminfoKiB(text: []const u8, key: []const u8) ?u64 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, key)) {
            var tokens = std.mem.tokenizeScalar(u8, line[key.len..], ' ');
            const num_tok = tokens.next() orelse return null;
            return std.fmt.parseInt(u64, num_tok, 10) catch null;
        }
    }
    return null;
}

pub fn collectSnapshot(io: std.Io, arena: std.mem.Allocator) !health.StaticSnapshot {
    // 1. Hostname
    var host_buf: [256]u8 = undefined;
    const hostname = if (readProcFile(io, "/proc/sys/kernel/hostname", &host_buf)) |raw| blk: {
        const trimmed = std.mem.trim(u8, raw, " \t\r\n\x00");
        break :blk try arena.dupe(u8, if (trimmed.len > 0) trimmed else "linux-node");
    } else |_| try arena.dupe(u8, "linux-node");

    // 2. Uptime
    var uptime_buf: [128]u8 = undefined;
    var uptime_sec: u64 = 0;
    if (readProcFile(io, "/proc/uptime", &uptime_buf)) |raw| {
        var tokens = std.mem.tokenizeAny(u8, raw, " \t\r\n");
        if (tokens.next()) |secs_tok| {
            const dot_idx = std.mem.findScalar(u8, secs_tok, '.') orelse secs_tok.len;
            uptime_sec = std.fmt.parseInt(u64, secs_tok[0..dot_idx], 10) catch 0;
        }
    } else |_| {}

    // 3. Memory
    var mem_buf: [4096]u8 = undefined;
    var mem_total: u64 = 0;
    var mem_used: u64 = 0;
    if (readProcFile(io, "/proc/meminfo", &mem_buf)) |raw| {
        const total_kib = parseMeminfoKiB(raw, "MemTotal:") orelse 0;
        const avail_kib = parseMeminfoKiB(raw, "MemAvailable:") orelse (parseMeminfoKiB(raw, "MemFree:") orelse 0);
        mem_total = total_kib * 1024;
        mem_used = (total_kib -| avail_kib) * 1024;
    } else |_| {}

    // 4. Root disk via statfs syscall
    var sfs: LinuxStatfs = std.mem.zeroes(LinuxStatfs);
    const rc = std.os.linux.syscall2(.statfs, @intFromPtr(@as([*:0]const u8, "/")), @intFromPtr(&sfs));
    var disks = try arena.alloc(proto.rpc.DiskUsage, 1);
    if (std.os.linux.errno(rc) == .SUCCESS) {
        const unit: u64 = if (sfs.f_frsize != 0) sfs.f_frsize else sfs.f_bsize;
        const total_bytes = sfs.f_blocks *| unit;
        const avail_bytes = sfs.f_bavail *| unit;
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
