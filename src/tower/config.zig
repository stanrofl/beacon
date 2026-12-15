const std = @import("std");
const stdx = @import("stdx");
const proto = @import("proto");

pub const NodeEntry = struct {
    node_id: []const u8,
    host: []const u8,
    port: u16 = 9470,
    labels: []const proto.rpc.LabelKV = &.{},
};

pub const InventoryConfig = struct {
    controller_key_path: ?[]const u8 = null,
    timeout_ms: u32 = 5000,
    nodes: []const NodeEntry,
};

pub const InventoryError = error{
    ParseZon,
    InvalidNodeId,
    DuplicateNodeId,
    InvalidNodeHost,
    InvalidNodePort,
    OutOfMemory,
};

pub const SelectorError = error{
    InvalidSelector,
    OutOfMemory,
};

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
    const inv = std.zon.parse.fromSlice(InventoryConfig, .{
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

    for (inv.nodes, 0..) |node, i| {
        if (node.node_id.len == 0 or node.node_id.len > 64) {
            return error.InvalidNodeId;
        }
        if (std.mem.trim(u8, node.host, " \t\r\n").len == 0) {
            return error.InvalidNodeHost;
        }
        if (node.port == 0) {
            return error.InvalidNodePort;
        }
        for (inv.nodes[0..i]) |prev| {
            if (std.mem.eql(u8, prev.node_id, node.node_id)) {
                return error.DuplicateNodeId;
            }
        }
    }
    return inv;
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

test "selector parsing and label matching" {
    var arena_impl: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();

    const inv_zon: [:0]const u8 =
        \\.{
        \\    .nodes = .{
        \\        .{
        \\            .node_id = "mac-local",
        \\            .host = "127.0.0.1",
        \\            .labels = .{
        \\                .{ .key = "role", .value = "workstation" },
        \\                .{ .key = "os", .value = "macos" },
        \\            },
        \\        },
        \\        .{
        \\            .node_id = "ubuntu-1",
        \\            .host = "10.0.0.2",
        \\            .labels = .{
        \\                .{ .key = "role", .value = "server" },
        \\                .{ .key = "os", .value = "linux" },
        \\            },
        \\        },
        \\    },
        \\}
    ;
    const inv = try parseInventory(std.testing.allocator, arena, inv_zon, "inv.zon");
    const matched = try selectNodesAlloc(arena, inv.nodes, null, "role=server,os=linux");
    try std.testing.expectEqual(@as(usize, 1), matched.len);
    try std.testing.expectEqualStrings("ubuntu-1", matched[0].node_id);

    try std.testing.expectError(error.InvalidSelector, parseSelectorAlloc(arena, "role"));
    try std.testing.expectError(error.InvalidSelector, parseSelectorAlloc(arena, "role="));
    try std.testing.expectError(error.NoMatchingNodes, selectNodesAlloc(arena, inv.nodes, "missing", null));

    const dup_zon: [:0]const u8 =
        \\.{
        \\    .nodes = .{
        \\        .{ .node_id = "n1", .host = "127.0.0.1" },
        \\        .{ .node_id = "n1", .host = "10.0.0.2" },
        \\    },
        \\}
    ;
    try std.testing.expectError(error.DuplicateNodeId, parseInventory(std.testing.allocator, arena, dup_zon, "dup.zon"));

    const empty_host_zon: [:0]const u8 =
        \\.{ .nodes = .{ .{ .node_id = "n1", .host = "" } } }
    ;
    try std.testing.expectError(error.InvalidNodeHost, parseInventory(std.testing.allocator, arena, empty_host_zon, "eh.zon"));

    const zero_port_zon: [:0]const u8 =
        \\.{ .nodes = .{ .{ .node_id = "n1", .host = "127.0.0.1", .port = 0 } } }
    ;
    try std.testing.expectError(error.InvalidNodePort, parseInventory(std.testing.allocator, arena, zero_port_zon, "zp.zon"));
}
