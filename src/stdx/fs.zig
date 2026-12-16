const std = @import("std");
const builtin = @import("builtin");

/// Reads an entire file into a null-terminated slice allocated from `allocator`.
pub fn readFileAllocZ(
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
    max_bytes: usize,
) ![:0]u8 {
    return std.Io.Dir.cwd().readFileAllocOptions(
        io,
        path,
        allocator,
        .limited(max_bytes),
        .of(u8),
        0,
    );
}

/// Writes `data` to `path` with private `0600` permissions on POSIX, creating parent directories.
pub fn writeFile0600(
    io: std.Io,
    path: []const u8,
    data: []const u8,
    overwrite: bool,
) !void {
    const perm: std.Io.File.Permissions = if (builtin.os.tag == .windows)
        .default_file
    else
        .fromMode(0o600);
    return writeFileWithPermissions(io, path, data, overwrite, perm);
}

/// Writes `data` to `path` with standard readable `0644` permissions on POSIX, creating parent directories.
pub fn writeFilePublic(
    io: std.Io,
    path: []const u8,
    data: []const u8,
    overwrite: bool,
) !void {
    const perm: std.Io.File.Permissions = if (builtin.os.tag == .windows)
        .default_file
    else
        .fromMode(0o644);
    return writeFileWithPermissions(io, path, data, overwrite, perm);
}

fn writeFileWithPermissions(
    io: std.Io,
    path: []const u8,
    data: []const u8,
    overwrite: bool,
    permissions: std.Io.File.Permissions,
) !void {
    if (std.Io.Dir.path.dirname(path)) |parent| {
        if (parent.len > 0) {
            try std.Io.Dir.cwd().createDirPath(io, parent);
        }
    }

    var file = try std.Io.Dir.cwd().createFile(io, path, .{
        .exclusive = !overwrite,
        .truncate = overwrite,
        .permissions = permissions,
    });
    defer file.close(io);

    if (builtin.os.tag != .windows) {
        try file.setPermissions(io, permissions);
    }
    try file.writeStreamingAll(io, data);
    file.sync(io) catch {};
}

/// Returns true if `path` exists and can be stat'd.
pub fn fileExists(io: std.Io, path: []const u8) bool {
    _ = std.Io.Dir.cwd().statFile(io, path, .{}) catch return false;
    return true;
}

/// Resolves the per-user default Beacon config directory (`~/.config/beacon` or `%APPDATA%\beacon`).
pub fn defaultConfigDirAlloc(
    allocator: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
) ![]u8 {
    if (builtin.os.tag == .windows) {
        if (environ_map.get("APPDATA")) |appdata| {
            return std.fs.path.join(allocator, &.{ appdata, "beacon" });
        }
        if (environ_map.get("USERPROFILE")) |profile| {
            return std.fs.path.join(allocator, &.{ profile, ".config", "beacon" });
        }
        return error.MissingHomeDirectory;
    }

    if (environ_map.get("XDG_CONFIG_HOME")) |xdg| {
        if (xdg.len > 0) {
            return std.fs.path.join(allocator, &.{ xdg, "beacon" });
        }
    }
    if (environ_map.get("HOME")) |home| {
        return std.fs.path.join(allocator, &.{ home, ".config", "beacon" });
    }
    return error.MissingHomeDirectory;
}

/// Expands leading `~` or `~/` (and `~\` on Windows) against `home_dir_opt`.
pub fn expandHomeWithBaseAlloc(
    allocator: std.mem.Allocator,
    home_dir_opt: ?[]const u8,
    path: []const u8,
) error{OutOfMemory}![]u8 {
    if (home_dir_opt) |home| {
        if (home.len > 0) {
            if (std.mem.eql(u8, path, "~")) {
                return allocator.dupe(u8, home);
            }
            if (std.mem.startsWith(u8, path, "~/") or
                (builtin.os.tag == .windows and std.mem.startsWith(u8, path, "~\\")))
            {
                return std.fs.path.join(allocator, &.{ home, path[2..] });
            }
        }
    }
    return allocator.dupe(u8, path);
}

/// Expands leading `~` or `~/` using `HOME` (or `USERPROFILE` on Windows).
pub fn expandHomeAlloc(
    allocator: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    path: []const u8,
) error{OutOfMemory}![]u8 {
    const home_opt: ?[]const u8 = if (builtin.os.tag == .windows)
        environ_map.get("USERPROFILE") orelse environ_map.get("HOME")
    else
        environ_map.get("HOME");
    return expandHomeWithBaseAlloc(allocator, home_opt, path);
}

test "expandHomeWithBaseAlloc expands tilde prefixes cleanly" {
    const gpa = std.testing.allocator;

    const p1 = try expandHomeWithBaseAlloc(gpa, "/Users/alice", "~");
    defer gpa.free(p1);
    try std.testing.expectEqualStrings("/Users/alice", p1);

    const p2 = try expandHomeWithBaseAlloc(gpa, "/Users/alice", "~/.config/beacon/controller.key");
    defer gpa.free(p2);
    const expected_p2 = try std.fs.path.join(gpa, &.{ "/Users/alice", ".config/beacon/controller.key" });
    defer gpa.free(expected_p2);
    try std.testing.expectEqualStrings(expected_p2, p2);

    const p3 = try expandHomeWithBaseAlloc(gpa, "/Users/alice", "/etc/beacon/beacond.zon");
    defer gpa.free(p3);
    try std.testing.expectEqualStrings("/etc/beacon/beacond.zon", p3);

    const p4 = try expandHomeWithBaseAlloc(gpa, "/Users/alice", "rel/path");
    defer gpa.free(p4);
    try std.testing.expectEqualStrings("rel/path", p4);

    const p5 = try expandHomeWithBaseAlloc(gpa, null, "~/controller.pub");
    defer gpa.free(p5);
    try std.testing.expectEqualStrings("~/controller.pub", p5);
}
