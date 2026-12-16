const std = @import("std");
const builtin = @import("builtin");

extern "c" fn sysctlbyname(name: [*:0]const u8, oldp: ?*anyopaque, oldlenp: ?*usize, newp: ?*anyopaque, newlen: usize) c_int;

const ComputerNameDnsHostname: c_int = 1;
extern "kernel32" fn GetComputerNameExW(NameType: c_int, lpBuffer: [*]u16, nSize: *u32) callconv(.winapi) i32;
extern "kernel32" fn GetComputerNameW(lpBuffer: [*]u16, nSize: *u32) callconv(.winapi) i32;

/// Returns the local host's hostname, falling back to an OS-specific default if unavailable.
pub fn localHostnameAlloc(io: std.Io, allocator: std.mem.Allocator) error{OutOfMemory}![]u8 {
    switch (builtin.os.tag) {
        .macos => {
            var host_buf: [256]u8 = @splat(0);
            var host_len: usize = host_buf.len;
            if (sysctlbyname("kern.hostname", &host_buf, &host_len, null, 0) == 0 and host_len > 0) {
                const raw = host_buf[0..host_len];
                const trimmed = std.mem.trim(u8, std.mem.sliceTo(raw, 0), " \t\r\n");
                if (trimmed.len > 0) return allocator.dupe(u8, trimmed);
            }
            return allocator.dupe(u8, "macos-node");
        },
        .linux => {
            if (std.Io.Dir.openFileAbsolute(io, "/proc/sys/kernel/hostname", .{})) |file| {
                defer file.close(io);
                var buf: [256]u8 = undefined;
                var reader = file.reader(io, &.{});
                if (reader.interface.readSliceShort(&buf)) |n| {
                    const trimmed = std.mem.trim(u8, buf[0..n], " \t\r\n\x00");
                    if (trimmed.len > 0) return allocator.dupe(u8, trimmed);
                } else |_| {}
            } else |_| {}
            return allocator.dupe(u8, "linux-node");
        },
        .windows => {
            var wname: [256]u16 = undefined;
            var wlen: u32 = wname.len;
            if (GetComputerNameExW(ComputerNameDnsHostname, &wname, &wlen) != 0 and wlen > 0) {
                const utf8 = std.unicode.utf16LeToUtf8Alloc(allocator, wname[0..wlen]) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => null,
                };
                if (utf8) |name| {
                    defer allocator.free(name);
                    const trimmed = std.mem.trim(u8, name, " \t\r\n\x00");
                    if (trimmed.len > 0) return allocator.dupe(u8, trimmed);
                }
            }
            wlen = wname.len;
            if (GetComputerNameW(&wname, &wlen) != 0 and wlen > 0) {
                const utf8 = std.unicode.utf16LeToUtf8Alloc(allocator, wname[0..wlen]) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => null,
                };
                if (utf8) |name| {
                    defer allocator.free(name);
                    const trimmed = std.mem.trim(u8, name, " \t\r\n\x00");
                    if (trimmed.len > 0) return allocator.dupe(u8, trimmed);
                }
            }
            return allocator.dupe(u8, "windows-node");
        },
        else => return allocator.dupe(u8, "beacon-node"),
    }
}

/// Returns a valid 1..64-byte default node ID derived from the local hostname.
pub fn defaultNodeIdAlloc(io: std.Io, allocator: std.mem.Allocator) error{OutOfMemory}![]u8 {
    const raw = try localHostnameAlloc(io, allocator);
    defer allocator.free(raw);

    const trimmed = std.mem.trim(u8, raw, " \t\r\n\x00");
    if (trimmed.len == 0) {
        return allocator.dupe(u8, "beacon-node");
    }

    var end: usize = @min(trimmed.len, 64);
    while (end > 0 and (trimmed[end - 1] & 0xC0) == 0x80) {
        end -= 1;
    }
    if (end == 0) {
        return allocator.dupe(u8, "beacon-node");
    }
    return allocator.dupe(u8, trimmed[0..end]);
}

test "localHostnameAlloc and defaultNodeIdAlloc return bounded non-empty names" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const hostname = try localHostnameAlloc(io, gpa);
    defer gpa.free(hostname);
    try std.testing.expect(hostname.len > 0);

    const node_id = try defaultNodeIdAlloc(io, gpa);
    defer gpa.free(node_id);
    try std.testing.expect(node_id.len > 0 and node_id.len <= 64);
}
