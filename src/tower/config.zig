const std = @import("std");
const stdx = @import("stdx");
const proto = @import("proto");

pub const default_port: u16 = 9470;
pub const default_timeout_ms: u32 = 5000;

pub const RawNodeEntry = struct {
    id: []const u8,
    host: ?[]const u8 = null,
    port: ?u16 = null,
    labels: []const []const u8 = &.{},
};

pub const RawInventoryConfig = struct {
    key: ?[]const u8 = null,
    timeout_ms: u32 = default_timeout_ms,
    nodes: []const RawNodeEntry = &.{},
};

pub const NodeEntry = struct {
    node_id: []const u8,
    host: []const u8,
    port: u16 = default_port,
    labels: []const proto.rpc.LabelKV = &.{},
};

pub const InventoryConfig = struct {
    controller_key_path: ?[]const u8 = null,
    timeout_ms: u32 = default_timeout_ms,
    nodes: []const NodeEntry = &.{},
};

pub const InventoryError = error{
    ParseZon,
    InvalidNodeId,
    DuplicateNodeId,
    InvalidNodeHost,
    InvalidNodePort,
    InvalidLabel,
    OutOfMemory,
};

pub const DirectTargetError = error{
    InvalidNodeId,
    InvalidNodeHost,
    InvalidNodePort,
    ConflictingNodeId,
    OutOfMemory,
};

pub const SelectorError = error{
    InvalidSelector,
    OutOfMemory,
};

/// Parses a `"key=value"` label string.
pub fn parseLabelEntry(raw: []const u8) error{InvalidLabel}!proto.rpc.LabelKV {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    const eq_idx = std.mem.findScalar(u8, trimmed, '=') orelse return error.InvalidLabel;
    const key = std.mem.trim(u8, trimmed[0..eq_idx], " \t");
    const val = std.mem.trim(u8, trimmed[eq_idx + 1 ..], " \t");
    if (key.len == 0 or val.len == 0) return error.InvalidLabel;
    return .{ .key = key, .value = val };
}

/// Loads and validates an `inventory.zon` file from disk.
pub fn loadInventory(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    path: []const u8,
) !InventoryConfig {
    const source = try stdx.fs.readFileAllocZ(io, arena, path, 1024 * 1024);
    return parseInventory(gpa, arena, source, path);
}

pub fn parseInventory(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    source: [:0]const u8,
    path_label: []const u8,
) InventoryError!InventoryConfig {
    var diagnostics: std.zon.parse.Diagnostics = undefined;
    const raw_inv = std.zon.parse.fromSlice(RawInventoryConfig, .{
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

    const nodes = try arena.alloc(NodeEntry, raw_inv.nodes.len);
    for (raw_inv.nodes, 0..) |raw_node, i| {
        if (raw_node.id.len == 0 or raw_node.id.len > 64) {
            return error.InvalidNodeId;
        }
        for (nodes[0..i]) |prev| {
            if (std.mem.eql(u8, prev.node_id, raw_node.id)) {
                return error.DuplicateNodeId;
            }
        }

        const addr_str = raw_node.host orelse raw_node.id;
        const hp = stdx.net.parseHostPort(addr_str, default_port) catch |err| switch (err) {
            error.InvalidAddress => return error.InvalidNodeHost,
            error.InvalidPort => return error.InvalidNodePort,
        };
        if (hp.host.len == 0) {
            return error.InvalidNodeHost;
        }

        const port: u16 = if (raw_node.port) |explicit_port| blk: {
            if (explicit_port == 0) return error.InvalidNodePort;
            if (hp.has_explicit_port and hp.port != explicit_port) {
                return error.InvalidNodePort;
            }
            break :blk explicit_port;
        } else hp.port;

        const labels = try arena.alloc(proto.rpc.LabelKV, raw_node.labels.len);
        for (raw_node.labels, 0..) |raw_lbl, li| {
            labels[li] = try parseLabelEntry(raw_lbl);
        }

        nodes[i] = .{
            .node_id = raw_node.id,
            .host = hp.host,
            .port = port,
            .labels = labels,
        };
    }

    return .{
        .controller_key_path = raw_inv.key,
        .timeout_ms = raw_inv.timeout_ms,
        .nodes = nodes,
    };
}

/// Parses an ad-hoc target spec (`<id>@<host[:port]>` or `<host[:port]>`) into a `NodeEntry`.
/// Loopback hosts without an explicit node ID default to the local hostname (matching `beacond`).
pub fn parseDirectTargetAlloc(
    io: std.Io,
    arena: std.mem.Allocator,
    spec: []const u8,
    explicit_node_id: ?[]const u8,
) DirectTargetError!NodeEntry {
    const trimmed = std.mem.trim(u8, spec, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidNodeHost;

    if (std.mem.findScalar(u8, trimmed, '@')) |at_idx| {
        if (explicit_node_id != null) return error.ConflictingNodeId;
        const id_part = trimmed[0..at_idx];
        const addr_part = trimmed[at_idx + 1 ..];
        if (id_part.len == 0 or id_part.len > 64) return error.InvalidNodeId;
        if (std.mem.findScalar(u8, addr_part, '@') != null) return error.InvalidNodeHost;

        const hp = stdx.net.parseHostPort(addr_part, default_port) catch |err| switch (err) {
            error.InvalidAddress => return error.InvalidNodeHost,
            error.InvalidPort => return error.InvalidNodePort,
        };
        if (hp.host.len == 0) return error.InvalidNodeHost;

        return .{
            .node_id = try arena.dupe(u8, id_part),
            .host = try arena.dupe(u8, hp.host),
            .port = hp.port,
        };
    }

    const hp = stdx.net.parseHostPort(trimmed, default_port) catch |err| switch (err) {
        error.InvalidAddress => return error.InvalidNodeHost,
        error.InvalidPort => return error.InvalidNodePort,
    };
    if (hp.host.len == 0) return error.InvalidNodeHost;

    const node_id: []const u8 = if (explicit_node_id) |eid| blk: {
        if (eid.len == 0 or eid.len > 64) return error.InvalidNodeId;
        break :blk try arena.dupe(u8, eid);
    } else if (stdx.net.isLoopbackHost(hp.host)) blk: {
        break :blk try stdx.host.defaultNodeIdAlloc(io, arena);
    } else blk: {
        if (hp.host.len > 64) return error.InvalidNodeId;
        break :blk try arena.dupe(u8, hp.host);
    };

    return .{
        .node_id = node_id,
        .host = try arena.dupe(u8, hp.host),
        .port = hp.port,
    };
}

fn writeZonString(writer: *std.Io.Writer, s: []const u8) !void {
    try std.zon.stringify.serialize(s, .{}, writer);
}

/// Formats an `InventoryConfig` into compact, minimal ZON.
pub fn formatInventoryZonAlloc(arena: std.mem.Allocator, inv: InventoryConfig) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(arena);
    defer out.deinit();

    try out.writer.writeAll(".{\n");
    if (inv.controller_key_path) |key_path| {
        try out.writer.writeAll("    .key = ");
        try writeZonString(&out.writer, key_path);
        try out.writer.writeAll(",\n");
    }
    if (inv.timeout_ms != default_timeout_ms) {
        try out.writer.print("    .timeout_ms = {d},\n", .{inv.timeout_ms});
    }

    if (inv.nodes.len == 0) {
        try out.writer.writeAll("    .nodes = .{},\n");
    } else {
        try out.writer.writeAll("    .nodes = .{\n");
        for (inv.nodes) |node| {
            try out.writer.writeAll("        .{ .id = ");
            try writeZonString(&out.writer, node.node_id);

            const omit_host = std.mem.eql(u8, node.host, node.node_id) and node.port == default_port;
            if (!omit_host) {
                try out.writer.writeAll(", .host = ");
                if (node.port == default_port) {
                    if (std.mem.findScalar(u8, node.host, ':') != null) {
                        const bracketed = try std.fmt.allocPrint(arena, "[{s}]", .{node.host});
                        try writeZonString(&out.writer, bracketed);
                    } else {
                        try writeZonString(&out.writer, node.host);
                    }
                } else {
                    const host_port = if (std.mem.findScalar(u8, node.host, ':') != null)
                        try std.fmt.allocPrint(arena, "[{s}]:{d}", .{ node.host, node.port })
                    else
                        try std.fmt.allocPrint(arena, "{s}:{d}", .{ node.host, node.port });
                    try writeZonString(&out.writer, host_port);
                }
            }

            if (node.labels.len > 0) {
                try out.writer.writeAll(", .labels = .{ ");
                for (node.labels, 0..) |lbl, idx| {
                    if (idx > 0) try out.writer.writeAll(", ");
                    const kv = try std.fmt.allocPrint(arena, "{s}={s}", .{ lbl.key, lbl.value });
                    try writeZonString(&out.writer, kv);
                }
                try out.writer.writeAll(" }");
            }
            try out.writer.writeAll(" },\n");
        }
        try out.writer.writeAll("    },\n");
    }
    try out.writer.writeAll("}\n");

    return arena.dupe(u8, out.written());
}

/// Parses comma-separated `key=value` selectors (kubectl-style AND semantics).
pub fn parseSelectorAlloc(
    arena: std.mem.Allocator,
    selector_expr: []const u8,
) SelectorError![]const proto.rpc.LabelKV {
    const trimmed = std.mem.trim(u8, selector_expr, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidSelector;

    var list: std.ArrayList(proto.rpc.LabelKV) = .empty;
    var parts = std.mem.splitScalar(u8, trimmed, ',');
    while (parts.next()) |raw_part| {
        const part = std.mem.trim(u8, raw_part, " \t");
        if (part.len == 0) return error.InvalidSelector;
        const eq_idx = std.mem.findScalar(u8, part, '=') orelse return error.InvalidSelector;
        const key = std.mem.trim(u8, part[0..eq_idx], " \t");
        const val = std.mem.trim(u8, part[eq_idx + 1 ..], " \t");
        if (key.len == 0 or val.len == 0) return error.InvalidSelector;
        try list.append(arena, .{ .key = key, .value = val });
    }
    return list.toOwnedSlice(arena);
}

/// Returns true iff `node` contains every label key=value pair in `selectors`.
pub fn matchesNode(node: NodeEntry, selectors: []const proto.rpc.LabelKV) bool {
    for (selectors) |sel| {
        var found = false;
        for (node.labels) |lbl| {
            if (std.mem.eql(u8, lbl.key, sel.key) and std.mem.eql(u8, lbl.value, sel.value)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

/// Filters `nodes` by optional `-t <node_id|all>` and `-l <k=v,...>` selectors.
pub fn selectNodesAlloc(
    arena: std.mem.Allocator,
    nodes: []const NodeEntry,
    target_opt: ?[]const u8,
    selector_opt: ?[]const u8,
) ![]const NodeEntry {
    const selectors = if (selector_opt) |expr|
        try parseSelectorAlloc(arena, expr)
    else
        &.{};

    const filter_target: ?[]const u8 = if (target_opt) |t|
        if (std.mem.eql(u8, t, "all")) null else t
    else
        null;

    var out: std.ArrayList(NodeEntry) = .empty;
    for (nodes) |node| {
        if (filter_target) |t| {
            if (!std.mem.eql(u8, node.node_id, t)) continue;
        }
        if (!matchesNode(node, selectors)) continue;
        try out.append(arena, node);
    }

    if (out.items.len == 0) {
        return error.NoMatchingNodes;
    }
    return out.toOwnedSlice(arena);
}

test "inventory parsing, selector matching, and validation" {
    var arena_impl: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();

    const inv_zon: [:0]const u8 =
        \\.{
        \\    .nodes = .{
        \\        .{ .id = "mac-local", .host = "127.0.0.1", .labels = .{ "role=workstation", "os=macos" } },
        \\        .{ .id = "ubuntu-1", .host = "10.0.0.2:9471", .labels = .{ "role=server", "os=linux" } },
        \\        .{ .id = "nas.lan" },
        \\        .{ .id = "v6-node", .host = "[::1]:9472" },
        \\    },
        \\}
    ;
    const inv = try parseInventory(std.testing.allocator, arena, inv_zon, "inv.zon");
    try std.testing.expectEqual(@as(usize, 4), inv.nodes.len);
    try std.testing.expectEqual(@as(u16, 9470), inv.nodes[0].port);
    try std.testing.expectEqualStrings("10.0.0.2", inv.nodes[1].host);
    try std.testing.expectEqual(@as(u16, 9471), inv.nodes[1].port);
    try std.testing.expectEqualStrings("nas.lan", inv.nodes[2].host);
    try std.testing.expectEqual(@as(u16, 9470), inv.nodes[2].port);
    try std.testing.expectEqualStrings("::1", inv.nodes[3].host);
    try std.testing.expectEqual(@as(u16, 9472), inv.nodes[3].port);

    const matched = try selectNodesAlloc(arena, inv.nodes, null, "role=server,os=linux");
    try std.testing.expectEqual(@as(usize, 1), matched.len);
    try std.testing.expectEqualStrings("ubuntu-1", matched[0].node_id);

    try std.testing.expectError(error.InvalidSelector, parseSelectorAlloc(arena, "role"));
    try std.testing.expectError(error.InvalidSelector, parseSelectorAlloc(arena, "role="));
    try std.testing.expectError(error.NoMatchingNodes, selectNodesAlloc(arena, inv.nodes, "missing", null));

    // Empty nodes list is valid.
    const empty_inv = try parseInventory(std.testing.allocator, arena, ".{ .nodes = .{} }", "empty.zon");
    try std.testing.expectEqual(@as(usize, 0), empty_inv.nodes.len);

    // Duplicate ID, empty host, zero port, conflicting port, and bad label are rejected.
    const dup_zon: [:0]const u8 =
        \\.{
        \\    .nodes = .{
        \\        .{ .id = "n1", .host = "127.0.0.1" },
        \\        .{ .id = "n1", .host = "10.0.0.2" },
        \\    },
        \\}
    ;
    try std.testing.expectError(error.DuplicateNodeId, parseInventory(std.testing.allocator, arena, dup_zon, "dup.zon"));

    const empty_host_zon: [:0]const u8 =
        \\.{ .nodes = .{ .{ .id = "n1", .host = "" } } }
    ;
    try std.testing.expectError(error.InvalidNodeHost, parseInventory(std.testing.allocator, arena, empty_host_zon, "eh.zon"));

    const zero_port_zon: [:0]const u8 =
        \\.{ .nodes = .{ .{ .id = "n1", .host = "127.0.0.1", .port = 0 } } }
    ;
    try std.testing.expectError(error.InvalidNodePort, parseInventory(std.testing.allocator, arena, zero_port_zon, "zp.zon"));

    const conflict_port_zon: [:0]const u8 =
        \\.{ .nodes = .{ .{ .id = "n1", .host = "127.0.0.1:9471", .port = 9472 } } }
    ;
    try std.testing.expectError(error.InvalidNodePort, parseInventory(std.testing.allocator, arena, conflict_port_zon, "cp.zon"));

    const bad_lbl_zon: [:0]const u8 =
        \\.{ .nodes = .{ .{ .id = "n1", .labels = .{ "broken" } } } }
    ;
    try std.testing.expectError(error.InvalidLabel, parseInventory(std.testing.allocator, arena, bad_lbl_zon, "bl.zon"));
}

test "formatInventoryZonAlloc roundtrips through parseInventory" {
    var arena_impl: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();

    const inv_in: InventoryConfig = .{
        .controller_key_path = "~/.config/beacon/controller.key",
        .timeout_ms = 2500,
        .nodes = &.{
            .{
                .node_id = "mac-local",
                .host = "127.0.0.1",
                .port = 9470,
                .labels = &.{.{ .key = "role", .value = "workstation" }},
            },
            .{
                .node_id = "ubuntu-1",
                .host = "ubuntu-1",
                .port = 9470,
            },
            .{
                .node_id = "v6",
                .host = "::1",
                .port = 9475,
            },
        },
    };

    const formatted = try formatInventoryZonAlloc(arena, inv_in);
    const formatted_z = try arena.dupeSentinel(u8, formatted, 0);
    const reparsed = try parseInventory(std.testing.allocator, arena, formatted_z, "roundtrip.zon");

    try std.testing.expectEqualStrings("~/.config/beacon/controller.key", reparsed.controller_key_path.?);
    try std.testing.expectEqual(@as(u32, 2500), reparsed.timeout_ms);
    try std.testing.expectEqual(@as(usize, 3), reparsed.nodes.len);
    try std.testing.expectEqualStrings("mac-local", reparsed.nodes[0].node_id);
    try std.testing.expectEqualStrings("127.0.0.1", reparsed.nodes[0].host);
    try std.testing.expectEqualStrings("role", reparsed.nodes[0].labels[0].key);
    try std.testing.expectEqualStrings("ubuntu-1", reparsed.nodes[1].host);
    try std.testing.expectEqualStrings("::1", reparsed.nodes[2].host);
    try std.testing.expectEqual(@as(u16, 9475), reparsed.nodes[2].port);
}

test "parseDirectTargetAlloc handles id@host:port, loopback default node_id, IPv6, and errors" {
    var arena_impl: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    const local_default = try stdx.host.defaultNodeIdAlloc(io, arena);

    const n1 = try parseDirectTargetAlloc(io, arena, "mac@127.0.0.1", null);
    try std.testing.expectEqualStrings("mac", n1.node_id);
    try std.testing.expectEqualStrings("127.0.0.1", n1.host);
    try std.testing.expectEqual(@as(u16, 9470), n1.port);

    const n2 = try parseDirectTargetAlloc(io, arena, "ubuntu-1@100.64.0.10:9471", null);
    try std.testing.expectEqualStrings("ubuntu-1", n2.node_id);
    try std.testing.expectEqualStrings("100.64.0.10", n2.host);
    try std.testing.expectEqual(@as(u16, 9471), n2.port);

    const n3 = try parseDirectTargetAlloc(io, arena, "v6@[::1]:9472", null);
    try std.testing.expectEqualStrings("v6", n3.node_id);
    try std.testing.expectEqualStrings("::1", n3.host);
    try std.testing.expectEqual(@as(u16, 9472), n3.port);

    const n4 = try parseDirectTargetAlloc(io, arena, "127.0.0.1", null);
    try std.testing.expectEqualStrings(local_default, n4.node_id);
    try std.testing.expectEqualStrings("127.0.0.1", n4.host);

    const n5 = try parseDirectTargetAlloc(io, arena, "localhost:9475", null);
    try std.testing.expectEqualStrings(local_default, n5.node_id);
    try std.testing.expectEqualStrings("localhost", n5.host);
    try std.testing.expectEqual(@as(u16, 9475), n5.port);

    const n6 = try parseDirectTargetAlloc(io, arena, "ubuntu-1.ts.net", null);
    try std.testing.expectEqualStrings("ubuntu-1.ts.net", n6.node_id);
    try std.testing.expectEqualStrings("ubuntu-1.ts.net", n6.host);

    const n7 = try parseDirectTargetAlloc(io, arena, "127.0.0.1:9475", "custom-mac");
    try std.testing.expectEqualStrings("custom-mac", n7.node_id);
    try std.testing.expectEqualStrings("127.0.0.1", n7.host);
    try std.testing.expectEqual(@as(u16, 9475), n7.port);

    try std.testing.expectError(error.ConflictingNodeId, parseDirectTargetAlloc(io, arena, "a@127.0.0.1", "b"));
    try std.testing.expectError(error.InvalidNodeId, parseDirectTargetAlloc(io, arena, "@127.0.0.1", null));
    try std.testing.expectError(error.InvalidNodeHost, parseDirectTargetAlloc(io, arena, "a@b@c", null));
    try std.testing.expectError(error.InvalidNodeHost, parseDirectTargetAlloc(io, arena, ":9470", null));
    try std.testing.expectError(error.InvalidNodePort, parseDirectTargetAlloc(io, arena, "127.0.0.1:0", null));
}
