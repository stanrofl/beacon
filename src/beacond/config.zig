const std = @import("std");
const stdx = @import("stdx");
const proto = @import("proto");

pub const BeacondConfig = struct {
    node_id: []const u8,
    listen_host: []const u8 = "127.0.0.1",
    listen_port: u16 = 9470,
    allow_any_listen: bool = false,
    labels: []const proto.rpc.LabelKV = &.{},
    capabilities: proto.rpc.Capabilities = .{},
    exec_allowlist: []const []const u8 = &.{},
    docker_socket_path: []const u8 = "/var/run/docker.sock",
    authorized_controllers: []const []const u8,
};

pub const ValidatedConfig = struct {
    raw: BeacondConfig,
    authorized_keys: []const proto.auth.AuthorizedKey,
};

pub const ConfigError = error{
    ParseZon,
    InvalidNodeId,
    InvalidListenPort,
    UnsafeWildcardBind,
    NoAuthorizedControllers,
    InvalidControllerKey,
    OutOfMemory,
};

/// Loads and validates a `beacond.zon` configuration file from disk.
pub fn loadFromFile(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    path: []const u8,
) !ValidatedConfig {
    const source = try stdx.fs.readFileAllocZ(io, arena, path, 256 * 1024);
    return parseAndValidate(gpa, arena, source, path);
}

/// Parses ZON config bytes and enforces fail-closed security invariants.
pub fn parseAndValidate(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    source: [:0]const u8,
    path_label: []const u8,
) ConfigError!ValidatedConfig {
    var diagnostics: std.zon.parse.Diagnostics = undefined;
    const cfg = std.zon.parse.fromSlice(BeacondConfig, .{
        .gpa = gpa,
        .arena = arena,
        .source = source,
        .diagnostics = &diagnostics,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ParseZon => {
            diagnostics.log(path_label);
            return error.ParseZon;
        },
    };

    if (cfg.node_id.len == 0 or cfg.node_id.len > 64) {
        return error.InvalidNodeId;
    }
    if (cfg.listen_port == 0) {
        return error.InvalidListenPort;
    }
    if (isWildcardListenHost(cfg.listen_host, cfg.listen_port) and !cfg.allow_any_listen) {
        return error.UnsafeWildcardBind;
    }
    if (cfg.authorized_controllers.len == 0) {
        return error.NoAuthorizedControllers;
    }

    const keys = try arena.alloc(proto.auth.AuthorizedKey, cfg.authorized_controllers.len);
    for (cfg.authorized_controllers, 0..) |hex_key, i| {
        keys[i] = proto.auth.decodePublicKeyHex(hex_key) catch return error.InvalidControllerKey;
    }

    return .{
        .raw = cfg,
        .authorized_keys = keys,
    };
}

/// Returns true if `host` is empty, `"*"`, or parses as an unspecified wildcard IP
/// (`0.0.0.0`, `::`, `::0`, `0:0:0:0:0:0:0:0`, `::ffff:0.0.0.0`, bracketed forms, etc.).
pub fn isWildcardListenHost(host: []const u8, port: u16) bool {
    var trimmed = std.mem.trim(u8, host, " \t\r\n");
    if (trimmed.len == 0 or std.mem.eql(u8, trimmed, "*")) return true;
    if (trimmed.len >= 2 and trimmed[0] == '[' and trimmed[trimmed.len - 1] == ']') {
        trimmed = trimmed[1 .. trimmed.len - 1];
    }
    if (std.Io.net.IpAddress.parse(trimmed, port)) |addr| {
        return stdx.net.isUnspecifiedAddress(addr);
    } else |_| {
        return false;
    }
}

/// Checks whether `argv0` is permitted by `capabilities.allow_exec` and `exec_allowlist`.
pub fn isExecCommandAllowed(cfg: BeacondConfig, argv0: []const u8) bool {
    if (!cfg.capabilities.allow_exec) return false;
    if (cfg.exec_allowlist.len == 0) return true;
    for (cfg.exec_allowlist) |allowed| {
        if (std.mem.eql(u8, allowed, argv0)) return true;
    }
    return false;
}

/// Returns true if `params` contains any embedded NUL byte in `argv` or `cwd`.
pub fn hasEmbeddedNulInExecParams(params: proto.rpc.ExecRunParams) bool {
    for (params.argv) |arg| {
        if (std.mem.findScalar(u8, arg, 0) != null) return true;
    }
    if (params.cwd) |cwd| {
        if (std.mem.findScalar(u8, cwd, 0) != null) return true;
    }
    return false;
}

/// Rejects bare/relative `argv[0]` combined with controller-supplied `cwd` when `exec_allowlist` is active.
pub fn isExecCwdCombinationAllowed(cfg: BeacondConfig, params: proto.rpc.ExecRunParams) bool {
    if (cfg.exec_allowlist.len == 0 or params.cwd == null) return true;
    if (params.argv.len == 0) return false;
    return std.fs.path.isAbsolute(params.argv[0]);
}

test "beacond config rejects placeholder key, empty keys, and unsafe wildcard bind" {
    const gpa = std.testing.allocator;
    var arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    const kp = proto.auth.Ed25519.KeyPair.generate(io);
    var pub_hex: [64]u8 = undefined;
    _ = stdx.hex.encodeLower(&kp.public_key.toBytes(), &pub_hex);

    // 1. Placeholder all-zero key is rejected.
    const placeholder_zon: [:0]const u8 =
        \\.{
        \\    .node_id = "n1",
        \\    .authorized_controllers = .{
        \\        "0000000000000000000000000000000000000000000000000000000000000000",
        \\    },
        \\}
    ;
    try std.testing.expectError(error.InvalidControllerKey, parseAndValidate(gpa, arena, placeholder_zon, "test.zon"));

    // 2. Empty key list is rejected.
    const empty_keys_zon: [:0]const u8 =
        \\.{
        \\    .node_id = "n1",
        \\    .authorized_controllers = .{},
        \\}
    ;
    try std.testing.expectError(error.NoAuthorizedControllers, parseAndValidate(gpa, arena, empty_keys_zon, "test.zon"));

    // 3. Wildcard binds (0.0.0.0, ::, ::0, expanded IPv6, IPv4-mapped IPv6) without allow_any_listen are rejected.
    const wildcard_hosts = [_][]const u8{
        "0.0.0.0",
        "::",
        "::0",
        "0:0:0:0:0:0:0:0",
        "::ffff:0.0.0.0",
        "[::]",
        "*",
    };
    for (wildcard_hosts) |wh| {
        const wildcard_zon = try std.fmt.allocPrintSentinel(
            arena,
            \\.{{
            \\    .node_id = "n1",
            \\    .listen_host = "{s}",
            \\    .authorized_controllers = .{{ "{s}" }},
            \\}}
        ,
            .{ wh, pub_hex },
            0,
        );
        try std.testing.expectError(error.UnsafeWildcardBind, parseAndValidate(gpa, arena, wildcard_zon, "test.zon"));
    }

    // 4. Valid config succeeds.
    const valid_zon = try std.fmt.allocPrintSentinel(
        arena,
        \\.{{
        \\    .node_id = "mac-local",
        \\    .listen_host = "127.0.0.1",
        \\    .listen_port = 9470,
        \\    .labels = .{{
        \\        .{{ .key = "role", .value = "workstation" }},
        \\    }},
        \\    .authorized_controllers = .{{ "{s}" }},
        \\}}
    ,
        .{pub_hex},
        0,
    );
    const parsed = try parseAndValidate(gpa, arena, valid_zon, "valid.zon");
    try std.testing.expectEqualStrings("mac-local", parsed.raw.node_id);
    try std.testing.expectEqual(@as(usize, 1), parsed.authorized_keys.len);
}

test "isExecCommandAllowed enforces allow_exec and exec_allowlist" {
    var cfg: BeacondConfig = .{
        .node_id = "n1",
        .authorized_controllers = &.{"00"},
    };
    try std.testing.expect(!isExecCommandAllowed(cfg, "/bin/echo"));

    cfg.capabilities.allow_exec = true;
    try std.testing.expect(isExecCommandAllowed(cfg, "/bin/echo"));

    cfg.exec_allowlist = &.{ "/bin/echo", "/usr/bin/uptime", "echo" };
    try std.testing.expect(isExecCommandAllowed(cfg, "/bin/echo"));
    try std.testing.expect(!isExecCommandAllowed(cfg, "/bin/sh"));

    // NUL byte detection & allowlist + relative argv0 + cwd guard.
    try std.testing.expect(hasEmbeddedNulInExecParams(.{ .argv = &.{ "/bin/echo", "a\x00b" } }));
    try std.testing.expect(hasEmbeddedNulInExecParams(.{ .argv = &.{"/bin/echo"}, .cwd = "/tmp\x00x" }));
    try std.testing.expect(!hasEmbeddedNulInExecParams(.{ .argv = &.{ "/bin/echo", "ok" }, .cwd = "/tmp" }));

    try std.testing.expect(isExecCwdCombinationAllowed(cfg, .{ .argv = &.{"/bin/echo"}, .cwd = "/tmp" }));
    try std.testing.expect(!isExecCwdCombinationAllowed(cfg, .{ .argv = &.{"echo"}, .cwd = "/tmp" }));
    try std.testing.expect(isExecCwdCombinationAllowed(cfg, .{ .argv = &.{"echo"}, .cwd = null }));
}
