const std = @import("std");
const stdx = @import("stdx");
const proto = @import("proto");

pub const default_listen_port: u16 = 9470;
pub const default_listen: []const u8 = "127.0.0.1:9470";
pub const default_docker_socket: []const u8 = "/var/run/docker.sock";

pub const BeacondFileConfig = struct {
    node_id: ?[]const u8 = null,
    listen: []const u8 = default_listen,
    allow_any_listen: bool = false,
    labels: []const []const u8 = &.{},
    allow_exec: bool = false,
    allow_containers: bool = false,
    allow_update: bool = true,
    exec_allowlist: []const []const u8 = &.{},
    docker_socket: []const u8 = default_docker_socket,
    keys: []const []const u8 = &.{},
};

pub const CliOverrides = struct {
    node_id: ?[]const u8 = null,
    listen: ?[]const u8 = null,
    allow_any_listen: bool = false,
    labels: []const []const u8 = &.{},
    allow_exec: bool = false,
    allow_containers: bool = false,
    no_update: bool = false,
    exec_allowlist: []const []const u8 = &.{},
    docker_socket: ?[]const u8 = null,
    keys: []const []const u8 = &.{},
};

pub const ValidatedConfig = struct {
    node_id: []const u8,
    listen_host: []const u8,
    listen_port: u16,
    allow_any_listen: bool,
    labels: []const proto.rpc.LabelKV,
    capabilities: proto.rpc.Capabilities,
    exec_allowlist: []const []const u8,
    docker_socket_path: []const u8,
    authorized_keys: []const proto.auth.AuthorizedKey,
};

pub const ConfigError = error{
    ParseZon,
    InvalidNodeId,
    InvalidListenAddress,
    InvalidListenPort,
    UnsafeWildcardBind,
    InvalidLabel,
    NoAuthorizedControllers,
    InvalidControllerKey,
    OutOfMemory,
};

/// Parses a `beacond.zon` source buffer into `BeacondFileConfig`.
pub fn parseZonFile(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    source: [:0]const u8,
    path_label: []const u8,
) error{ ParseZon, OutOfMemory }!BeacondFileConfig {
    var diagnostics: std.zon.parse.Diagnostics = undefined;
    return std.zon.parse.fromSlice(BeacondFileConfig, .{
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
}

/// Loads a `beacond.zon` configuration file from disk into `BeacondFileConfig`.
pub fn loadFileConfig(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    path: []const u8,
) !BeacondFileConfig {
    const source = try stdx.fs.readFileAllocZ(io, arena, path, 256 * 1024);
    return parseZonFile(gpa, arena, source, path);
}

/// Parses a `"key=value"` label entry.
pub fn parseLabelEntry(raw: []const u8) error{InvalidLabel}!proto.rpc.LabelKV {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    const eq_idx = std.mem.findScalar(u8, trimmed, '=') orelse return error.InvalidLabel;
    const key = std.mem.trim(u8, trimmed[0..eq_idx], " \t");
    const val = std.mem.trim(u8, trimmed[eq_idx + 1 ..], " \t");
    if (key.len == 0 or val.len == 0) return error.InvalidLabel;
    return .{ .key = key, .value = val };
}

fn isHex64(s: []const u8) bool {
    if (s.len != 64) return false;
    for (s) |c| {
        if (!std.ascii.isHex(c)) return false;
    }
    return true;
}

/// Resolves a controller key spec (64-char hex Ed25519 pubkey or path to a `.pub` file).
pub fn resolveKeySpec(
    io: std.Io,
    arena: std.mem.Allocator,
    environ_map: ?*const std.process.Environ.Map,
    spec: []const u8,
) ConfigError!proto.auth.AuthorizedKey {
    const trimmed = std.mem.trim(u8, spec, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidControllerKey;

    if (isHex64(trimmed)) {
        return proto.auth.decodePublicKeyHex(trimmed) catch return error.InvalidControllerKey;
    }

    const path = if (environ_map) |env|
        try stdx.fs.expandHomeAlloc(arena, env, trimmed)
    else
        trimmed;

    const contents = stdx.fs.readFileAllocZ(io, arena, path, 512) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidControllerKey,
    };
    return proto.auth.decodePublicKeyHex(contents) catch return error.InvalidControllerKey;
}

/// Merges optional file configuration with CLI overrides and enforces fail-closed security invariants.
pub fn buildAndValidate(
    io: std.Io,
    arena: std.mem.Allocator,
    environ_map: ?*const std.process.Environ.Map,
    file_cfg: BeacondFileConfig,
    overrides: CliOverrides,
) ConfigError!ValidatedConfig {
    const node_id = overrides.node_id orelse
        file_cfg.node_id orelse
        (stdx.host.defaultNodeIdAlloc(io, arena) catch return error.OutOfMemory);
    if (node_id.len == 0 or node_id.len > 64) {
        return error.InvalidNodeId;
    }

    const listen_spec = overrides.listen orelse file_cfg.listen;
    const hp = stdx.net.parseHostPort(listen_spec, default_listen_port) catch |err| switch (err) {
        error.InvalidAddress => return error.InvalidListenAddress,
        error.InvalidPort => return error.InvalidListenPort,
    };

    const allow_any_listen = file_cfg.allow_any_listen or overrides.allow_any_listen;
    if (isWildcardListenHost(hp.host, hp.port) and !allow_any_listen) {
        return error.UnsafeWildcardBind;
    }

    const listen_host = if (hp.host.len == 0) "0.0.0.0" else hp.host;

    const total_labels = file_cfg.labels.len + overrides.labels.len;
    const labels = try arena.alloc(proto.rpc.LabelKV, total_labels);
    var label_idx: usize = 0;
    for (file_cfg.labels) |raw_lbl| {
        labels[label_idx] = try parseLabelEntry(raw_lbl);
        label_idx += 1;
    }
    for (overrides.labels) |raw_lbl| {
        labels[label_idx] = try parseLabelEntry(raw_lbl);
        label_idx += 1;
    }

    const total_exec = file_cfg.exec_allowlist.len + overrides.exec_allowlist.len;
    const exec_allowlist = try arena.alloc([]const u8, total_exec);
    @memcpy(exec_allowlist[0..file_cfg.exec_allowlist.len], file_cfg.exec_allowlist);
    @memcpy(exec_allowlist[file_cfg.exec_allowlist.len..], overrides.exec_allowlist);

    const total_keys = file_cfg.keys.len + overrides.keys.len;
    if (total_keys == 0) {
        return error.NoAuthorizedControllers;
    }

    const authorized_keys = try arena.alloc(proto.auth.AuthorizedKey, total_keys);
    var key_idx: usize = 0;
    for (file_cfg.keys) |spec| {
        authorized_keys[key_idx] = try resolveKeySpec(io, arena, environ_map, spec);
        key_idx += 1;
    }
    for (overrides.keys) |spec| {
        authorized_keys[key_idx] = try resolveKeySpec(io, arena, environ_map, spec);
        key_idx += 1;
    }

    const capabilities: proto.rpc.Capabilities = .{
        .allow_exec = file_cfg.allow_exec or overrides.allow_exec,
        .allow_containers = file_cfg.allow_containers or overrides.allow_containers,
        .allow_update = if (overrides.no_update) false else file_cfg.allow_update,
    };

    const docker_socket_path = overrides.docker_socket orelse file_cfg.docker_socket;

    return .{
        .node_id = node_id,
        .listen_host = listen_host,
        .listen_port = hp.port,
        .allow_any_listen = allow_any_listen,
        .labels = labels,
        .capabilities = capabilities,
        .exec_allowlist = exec_allowlist,
        .docker_socket_path = docker_socket_path,
        .authorized_keys = authorized_keys,
    };
}

/// Parses ZON config bytes and enforces fail-closed security invariants.
pub fn parseAndValidate(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    source: [:0]const u8,
    path_label: []const u8,
) ConfigError!ValidatedConfig {
    const file_cfg = try parseZonFile(gpa, arena, source, path_label);
    return buildAndValidate(io, arena, null, file_cfg, .{});
}

fn writeZonString(writer: *std.Io.Writer, s: []const u8) !void {
    try std.zon.stringify.serialize(s, .{}, writer);
}

fn writeZonStringListField(
    writer: *std.Io.Writer,
    field_name: []const u8,
    items: []const []const u8,
) !void {
    if (items.len == 1) {
        try writer.print("    .{s} = .{{ ", .{field_name});
        try writeZonString(writer, items[0]);
        try writer.writeAll(" },\n");
        return;
    }
    try writer.print("    .{s} = .{{\n", .{field_name});
    for (items) |item| {
        try writer.writeAll("        ");
        try writeZonString(writer, item);
        try writer.writeAll(",\n");
    }
    try writer.writeAll("    },\n");
}

/// Formats a `BeacondFileConfig` as compact ZON, omitting fields equal to their defaults.
pub fn formatConfigZonAlloc(arena: std.mem.Allocator, cfg: BeacondFileConfig) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(arena);
    defer out.deinit();

    try out.writer.writeAll(".{\n");
    if (cfg.node_id) |nid| {
        try out.writer.writeAll("    .node_id = ");
        try writeZonString(&out.writer, nid);
        try out.writer.writeAll(",\n");
    }
    if (!std.mem.eql(u8, cfg.listen, default_listen)) {
        try out.writer.writeAll("    .listen = ");
        try writeZonString(&out.writer, cfg.listen);
        try out.writer.writeAll(",\n");
    }
    if (cfg.allow_any_listen) {
        try out.writer.writeAll("    .allow_any_listen = true,\n");
    }
    if (cfg.labels.len > 0) {
        try writeZonStringListField(&out.writer, "labels", cfg.labels);
    }
    if (cfg.allow_exec) {
        try out.writer.writeAll("    .allow_exec = true,\n");
    }
    if (cfg.exec_allowlist.len > 0) {
        try writeZonStringListField(&out.writer, "exec_allowlist", cfg.exec_allowlist);
    }
    if (cfg.allow_containers) {
        try out.writer.writeAll("    .allow_containers = true,\n");
    }
    if (!cfg.allow_update) {
        try out.writer.writeAll("    .allow_update = false,\n");
    }
    if (!std.mem.eql(u8, cfg.docker_socket, default_docker_socket)) {
        try out.writer.writeAll("    .docker_socket = ");
        try writeZonString(&out.writer, cfg.docker_socket);
        try out.writer.writeAll(",\n");
    }
    try writeZonStringListField(&out.writer, "keys", cfg.keys);
    try out.writer.writeAll("}\n");

    return arena.dupe(u8, out.written());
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
pub fn isExecCommandAllowed(cfg: ValidatedConfig, argv0: []const u8) bool {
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
pub fn isExecCwdCombinationAllowed(cfg: ValidatedConfig, params: proto.rpc.ExecRunParams) bool {
    if (cfg.exec_allowlist.len == 0 or params.cwd == null) return true;
    if (params.argv.len == 0) return false;
    return std.fs.path.isAbsolute(params.argv[0]);
}

test "beacond config rejects placeholder key, empty keys, unsafe wildcard bind, and bad labels" {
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
        \\    .keys = .{
        \\        "0000000000000000000000000000000000000000000000000000000000000000",
        \\    },
        \\}
    ;
    try std.testing.expectError(error.InvalidControllerKey, parseAndValidate(io, gpa, arena, placeholder_zon, "test.zon"));

    // 2. Empty key list is rejected.
    const empty_keys_zon: [:0]const u8 =
        \\.{
        \\    .node_id = "n1",
        \\    .keys = .{},
        \\}
    ;
    try std.testing.expectError(error.NoAuthorizedControllers, parseAndValidate(io, gpa, arena, empty_keys_zon, "test.zon"));

    // 3. Wildcard binds (0.0.0.0:9470, [::]:9470, ::, :9470, *:9470, etc.) without allow_any_listen are rejected.
    const wildcard_listens = [_][]const u8{
        "0.0.0.0",
        "0.0.0.0:9470",
        "::",
        "[::]:9470",
        "::0",
        "0:0:0:0:0:0:0:0",
        "::ffff:0.0.0.0",
        "[::]",
        "*",
        "*:9470",
        ":9470",
    };
    for (wildcard_listens) |wl| {
        const wildcard_zon = try std.fmt.allocPrintSentinel(
            arena,
            \\.{{
            \\    .node_id = "n1",
            \\    .listen = "{s}",
            \\    .keys = .{{ "{s}" }},
            \\}}
        ,
            .{ wl, pub_hex },
            0,
        );
        try std.testing.expectError(error.UnsafeWildcardBind, parseAndValidate(io, gpa, arena, wildcard_zon, "test.zon"));
    }

    // 4. Invalid port and malformed labels are rejected.
    const bad_port_zon = try std.fmt.allocPrintSentinel(
        arena,
        \\.{{ .listen = "127.0.0.1:0", .keys = .{{ "{s}" }} }}
    ,
        .{pub_hex},
        0,
    );
    try std.testing.expectError(error.InvalidListenPort, parseAndValidate(io, gpa, arena, bad_port_zon, "badport.zon"));

    for ([_][]const u8{ "badlabel", "k=", "=v", "  " }) |bad_lbl| {
        const bad_lbl_zon = try std.fmt.allocPrintSentinel(
            arena,
            \\.{{ .labels = .{{ "{s}" }}, .keys = .{{ "{s}" }} }}
        ,
            .{ bad_lbl, pub_hex },
            0,
        );
        try std.testing.expectError(error.InvalidLabel, parseAndValidate(io, gpa, arena, bad_lbl_zon, "badlbl.zon"));
    }

    // 5. Minimal 1-field config succeeds with hostname node_id and 127.0.0.1:9470 defaults.
    const minimal_zon = try std.fmt.allocPrintSentinel(
        arena,
        \\.{{ .keys = .{{ "{s}" }} }}
    ,
        .{pub_hex},
        0,
    );
    const minimal = try parseAndValidate(io, gpa, arena, minimal_zon, "minimal.zon");
    try std.testing.expect(minimal.node_id.len > 0 and minimal.node_id.len <= 64);
    try std.testing.expectEqualStrings("127.0.0.1", minimal.listen_host);
    try std.testing.expectEqual(@as(u16, 9470), minimal.listen_port);
    try std.testing.expectEqual(@as(usize, 1), minimal.authorized_keys.len);
    try std.testing.expect(minimal.capabilities.allow_update);
    try std.testing.expect(!minimal.capabilities.allow_exec);
}

test "beacond config supports .pub files, CLI overrides, and compact ZON formatting roundtrip" {
    const gpa = std.testing.allocator;
    var arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const kp = proto.auth.Ed25519.KeyPair.generate(io);
    var pub_line: [65]u8 = undefined;
    _ = stdx.hex.encodeLower(&kp.public_key.toBytes(), pub_line[0..64]);
    pub_line[64] = '\n';

    const pub_rel = try std.fmt.allocPrint(arena, ".zig-cache/tmp/{s}/controller.pub", .{tmp.sub_path});
    try stdx.fs.writeFilePublic(io, pub_rel, &pub_line, true);

    // 1. Zero-config CLI-only using .pub path + :9555 + allow_any_listen normalizes host to 0.0.0.0.
    const cli_only = try buildAndValidate(io, arena, null, .{}, .{
        .node_id = "mac-cli",
        .listen = ":9555",
        .allow_any_listen = true,
        .labels = &.{ "role=workstation", "os=macos" },
        .allow_exec = true,
        .no_update = true,
        .keys = &.{pub_rel},
    });
    try std.testing.expectEqualStrings("mac-cli", cli_only.node_id);
    try std.testing.expectEqualStrings("0.0.0.0", cli_only.listen_host);
    try std.testing.expectEqual(@as(u16, 9555), cli_only.listen_port);
    try std.testing.expect(cli_only.capabilities.allow_exec);
    try std.testing.expect(!cli_only.capabilities.allow_update);
    try std.testing.expectEqual(@as(usize, 2), cli_only.labels.len);
    try std.testing.expectEqualStrings("role", cli_only.labels[0].key);
    try std.testing.expectEqualStrings("workstation", cli_only.labels[0].value);
    try std.testing.expectEqual(@as(usize, 1), cli_only.authorized_keys.len);

    // 2. Minimal ZON formatting is 3 lines and roundtrips cleanly.
    const minimal_zon = try formatConfigZonAlloc(arena, .{
        .keys = &.{pub_line[0..64]},
    });
    try std.testing.expectEqualStrings(
        try std.fmt.allocPrint(arena, ".{{\n    .keys = .{{ \"{s}\" }},\n}}\n", .{pub_line[0..64]}),
        minimal_zon,
    );
    const minimal_zon_z = try arena.dupeSentinel(u8, minimal_zon, 0);
    const reparsed_min = try parseAndValidate(io, gpa, arena, minimal_zon_z, "reparsed-min.zon");
    try std.testing.expectEqual(@as(usize, 1), reparsed_min.authorized_keys.len);

    // 3. Full ZON formatting roundtrips cleanly including CLI merge.
    const full_zon = try formatConfigZonAlloc(arena, .{
        .node_id = "node\"1",
        .listen = "[::1]:9471",
        .labels = &.{"role=server"},
        .allow_exec = true,
        .exec_allowlist = &.{"/bin/echo"},
        .allow_update = false,
        .keys = &.{pub_line[0..64]},
    });
    const full_zon_z = try arena.dupeSentinel(u8, full_zon, 0);
    const file_cfg = try parseZonFile(gpa, arena, full_zon_z, "full.zon");
    const merged = try buildAndValidate(io, arena, null, file_cfg, .{
        .listen = "127.0.0.1:9480",
        .labels = &.{"env=dev"},
    });
    try std.testing.expectEqualStrings("node\"1", merged.node_id);
    try std.testing.expectEqualStrings("127.0.0.1", merged.listen_host);
    try std.testing.expectEqual(@as(u16, 9480), merged.listen_port);
    try std.testing.expectEqual(@as(usize, 2), merged.labels.len);
    try std.testing.expect(merged.capabilities.allow_exec);
    try std.testing.expect(!merged.capabilities.allow_update);
}

test "isExecCommandAllowed enforces allow_exec and exec_allowlist" {
    var cfg: ValidatedConfig = .{
        .node_id = "n1",
        .listen_host = "127.0.0.1",
        .listen_port = 9470,
        .allow_any_listen = false,
        .labels = &.{},
        .capabilities = .{},
        .exec_allowlist = &.{},
        .docker_socket_path = default_docker_socket,
        .authorized_keys = &.{},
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
