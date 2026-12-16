const std = @import("std");
const stdx = @import("stdx");
const proto = @import("proto");
const updater = @import("updater");
const config = @import("config.zig");

const NodeResult = struct {
    node_id: []const u8,
    ok: bool,
    rtt_ms: u64,
    health: ?proto.rpc.HealthResponse = null,
    err_msg: ?[]const u8 = null,
};

const WorkerJob = struct {
    io: std.Io,
    slot_arena: *std.heap.ArenaAllocator,
    key_pair: proto.auth.Ed25519.KeyPair,
    node: config.NodeEntry,
    timeout_ms: u32,
    out: *NodeResult,
};

const TargetOpts = struct {
    inv_path: ?[]const u8 = null,
    key_path: ?[]const u8 = null,
    target: ?[]const u8 = null,
    host: ?[]const u8 = null,
    selector: ?[]const u8 = null,
};

const ResolvedTargets = struct {
    nodes: []const config.NodeEntry,
    timeout_ms: u32,
    key_pair: proto.auth.Ed25519.KeyPair,
};

const ExecNodeResult = struct {
    node_id: []const u8,
    ok: bool = false,
    exit_code: i32 = -1,
    duration_ms: u64 = 0,
    timed_out: bool = false,
    signal: ?u8 = null,
    stdout: []const u8 = "",
    stderr: []const u8 = "",
    stdout_truncated: bool = false,
    stderr_truncated: bool = false,
    err_msg: ?[]const u8 = null,
};

const ExecMode = enum {
    raw_single,
    prefixed_multi,
    buffered_json,
};

const max_prefixed_line_bytes: usize = 64 * 1024;

const ExecJob = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    slot_arena: *std.heap.ArenaAllocator,
    key_pair: proto.auth.Ed25519.KeyPair,
    node: config.NodeEntry,
    connect_timeout_ms: u32,
    exec_timeout_sec: u32,
    params_json: []const u8,
    mode: ExecMode,
    output_mutex: *std.Io.Mutex,
    out: *ExecNodeResult,
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const io = init.io;

    const args = try init.minimal.args.toSlice(arena);
    if (args.len < 2) {
        try printRootUsage(io);
        std.process.exit(1);
    }

    const subcmd = args[1];
    if (std.mem.eql(u8, subcmd, "--version") or std.mem.eql(u8, subcmd, "-v")) {
        var out_buf: [128]u8 = undefined;
        var w = std.Io.File.stdout().writer(io, &out_buf);
        try w.interface.print("tower {s}\n", .{proto.agent_version});
        try w.interface.flush();
        return;
    } else if (std.mem.eql(u8, subcmd, "--help") or std.mem.eql(u8, subcmd, "-h")) {
        try printRootUsage(io);
        return;
    } else if (std.mem.eql(u8, subcmd, "keygen")) {
        try runKeygen(io, arena, init.environ_map, args[2..]);
    } else if (std.mem.eql(u8, subcmd, "node") or std.mem.eql(u8, subcmd, "nodes")) {
        try runNode(io, gpa, arena, init.environ_map, args[2..]);
    } else if (std.mem.eql(u8, subcmd, "health")) {
        try runHealth(io, gpa, arena, init.environ_map, args[2..]);
    } else if (std.mem.eql(u8, subcmd, "exec")) {
        try runExec(io, gpa, arena, init.environ_map, args[2..]);
    } else if (std.mem.eql(u8, subcmd, "containers")) {
        try runContainers(io, gpa, arena, init.environ_map, args[2..]);
    } else if (std.mem.eql(u8, subcmd, "update")) {
        try runUpdate(io, gpa, arena, init.environ_map, args[2..]);
    } else if (std.mem.eql(u8, subcmd, "release")) {
        try runRelease(io, arena, args[2..]);
    } else {
        fatal(io, "unknown subcommand '{s}' (try `tower --help`)", .{subcmd});
    }
}

fn findExistingInventoryPath(
    io: std.Io,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
) !?[]const u8 {
    if (stdx.fs.fileExists(io, "inventory.zon")) return "inventory.zon";
    const cfg_dir = stdx.fs.defaultConfigDirAlloc(arena, environ_map) catch return null;
    const candidate = try std.fs.path.join(arena, &.{ cfg_dir, "inventory.zon" });
    if (stdx.fs.fileExists(io, candidate)) return candidate;
    return null;
}

fn loadControllerKeyPair(
    io: std.Io,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    explicit_key_path: ?[]const u8,
    inv_key_path: ?[]const u8,
) !proto.auth.Ed25519.KeyPair {
    const raw_key_path = explicit_key_path orelse inv_key_path orelse blk: {
        const cfg_dir = stdx.fs.defaultConfigDirAlloc(arena, environ_map) catch {
            fatal(io, "controller.key path not configured and HOME/APPDATA unavailable", .{});
        };
        break :blk try std.fs.path.join(arena, &.{ cfg_dir, "controller.key" });
    };
    const key_path = try stdx.fs.expandHomeAlloc(arena, environ_map, raw_key_path);

    const key_hex = stdx.fs.readFileAllocZ(io, arena, key_path, 4096) catch |err| {
        if (err == error.FileNotFound) {
            fatal(io, "controller key '{s}' not found (run `tower keygen` to create one)", .{key_path});
        }
        fatal(io, "failed to read controller key '{s}': {s}", .{ key_path, @errorName(err) });
    };
    return proto.auth.decodeKeyPairHex(key_hex) catch |err| {
        fatal(io, "invalid controller key '{s}': {s}", .{ key_path, @errorName(err) });
    };
}

fn resolveTargetsAndKey(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    opts: TargetOpts,
) !ResolvedTargets {
    var nodes: []const config.NodeEntry = &.{};
    var timeout_ms: u32 = config.default_timeout_ms;
    var inv_key_path: ?[]const u8 = null;

    if (opts.host) |host_spec| {
        if (opts.selector != null) {
            fatal(io, "cannot combine --host with --selector", .{});
        }
        const explicit_id: ?[]const u8 = if (opts.target) |t|
            (if (std.mem.eql(u8, t, "all")) null else t)
        else
            null;
        const node = config.parseDirectTargetAlloc(io, arena, host_spec, explicit_id) catch |err| {
            fatal(io, "invalid --host '{s}': {s}", .{ host_spec, @errorName(err) });
        };
        const single = try arena.alloc(config.NodeEntry, 1);
        single[0] = node;
        nodes = single;
    } else if (opts.target != null and std.mem.findScalar(u8, opts.target.?, '@') != null) {
        if (opts.selector != null) {
            fatal(io, "cannot combine direct target with --selector", .{});
        }
        const node = config.parseDirectTargetAlloc(io, arena, opts.target.?, null) catch |err| {
            fatal(io, "invalid direct target '{s}': {s}", .{ opts.target.?, @errorName(err) });
        };
        const single = try arena.alloc(config.NodeEntry, 1);
        single[0] = node;
    } else if (opts.inv_path) |raw_inv_path| {
        const inv_path = try stdx.fs.expandHomeAlloc(arena, environ_map, raw_inv_path);
        const inv = config.loadInventory(io, gpa, arena, inv_path) catch |err| {
            fatal(io, "failed to load inventory '{s}': {s}", .{ inv_path, @errorName(err) });
        };
        nodes = config.selectNodesAlloc(arena, inv.nodes, opts.target, opts.selector) catch |err| {
            fatal(io, "node selection failed: {s}", .{@errorName(err)});
        };
        timeout_ms = inv.timeout_ms;
        inv_key_path = inv.controller_key_path;
    } else if (try findExistingInventoryPath(io, arena, environ_map)) |inv_path| {
        const inv = config.loadInventory(io, gpa, arena, inv_path) catch |err| {
            fatal(io, "failed to load inventory '{s}': {s}", .{ inv_path, @errorName(err) });
        };
        if (config.selectNodesAlloc(arena, inv.nodes, opts.target, opts.selector)) |matched| {
            nodes = matched;
            timeout_ms = inv.timeout_ms;
            inv_key_path = inv.controller_key_path;
        } else |err| {
            if (err == error.NoMatchingNodes and opts.selector == null and opts.target != null and stdx.net.looksLikeDirectAddress(opts.target.?)) {
                const node = config.parseDirectTargetAlloc(io, arena, opts.target.?, null) catch |derr| {
                    fatal(io, "invalid direct target '{s}': {s}", .{ opts.target.?, @errorName(derr) });
                };
                const single = try arena.alloc(config.NodeEntry, 1);
                single[0] = node;
                nodes = single;
                timeout_ms = inv.timeout_ms;
                inv_key_path = inv.controller_key_path;
            } else {
                fatal(io, "node selection failed: {s}", .{@errorName(err)});
            }
        }
    } else if (opts.target != null and !std.mem.eql(u8, opts.target.?, "all") and opts.selector == null) {
        const node = config.parseDirectTargetAlloc(io, arena, opts.target.?, null) catch |err| {
            fatal(io, "invalid direct target '{s}': {s}", .{ opts.target.?, @errorName(err) });
        };
        const single = try arena.alloc(config.NodeEntry, 1);
        single[0] = node;
        nodes = single;
    } else {
        fatal(io, "no inventory found (checked ./inventory.zon and ~/.config/beacon/inventory.zon); add a node with `tower node add <id> <host>` or target directly with `-t <id>@<host>` / `-H <host>`", .{});
    }

    const key_pair = try loadControllerKeyPair(io, arena, environ_map, opts.key_path, inv_key_path);
    return .{
        .nodes = nodes,
        .timeout_ms = timeout_ms,
        .key_pair = key_pair,
    };
}

fn runKeygen(
    io: std.Io,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    args: []const []const u8,
) !void {
    var out_dir_opt: ?[]const u8 = null;
    var prefix: []const u8 = "controller";
    var force = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--out") or std.mem.eql(u8, arg, "-o")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing directory after {s}", .{arg});
            out_dir_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--prefix") or std.mem.eql(u8, arg, "-p")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing name after {s}", .{arg});
            prefix = args[i];
            if (prefix.len == 0 or std.mem.findAny(u8, prefix, "/\\") != null) {
                fatal(io, "invalid --prefix '{s}'", .{prefix});
            }
        } else if (std.mem.eql(u8, arg, "--force") or std.mem.eql(u8, arg, "-f")) {
            force = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            var buf: [512]u8 = undefined;
            var w = std.Io.File.stdout().writer(io, &buf);
            try w.interface.writeAll(
                \\Usage: tower keygen [--out <dir>] [--prefix <name>] [--force]
                \\
                \\Generates an Ed25519 keypair (<prefix>.key + <prefix>.pub, default: controller).
                \\
            );
            try w.interface.flush();
            return;
        } else {
            fatal(io, "unknown keygen option: {s}", .{arg});
        }
    }

    const out_dir = out_dir_opt orelse (stdx.fs.defaultConfigDirAlloc(arena, environ_map) catch |err| {
        fatal(io, "cannot resolve default config directory: {s}", .{@errorName(err)});
    });

    const key_name = try std.fmt.allocPrint(arena, "{s}.key", .{prefix});
    const pub_name = try std.fmt.allocPrint(arena, "{s}.pub", .{prefix});
    const key_path = try std.fs.path.join(arena, &.{ out_dir, key_name });
    const pub_path = try std.fs.path.join(arena, &.{ out_dir, pub_name });

    const kp = proto.auth.Ed25519.KeyPair.generate(io);
    var sk_hex: [129]u8 = undefined;
    _ = stdx.hex.encodeLower(&kp.secret_key.toBytes(), sk_hex[0..128]);
    sk_hex[128] = '\n';

    var pk_hex: [65]u8 = undefined;
    _ = stdx.hex.encodeLower(&kp.public_key.toBytes(), pk_hex[0..64]);
    pk_hex[64] = '\n';

    stdx.fs.writeFile0600(io, key_path, &sk_hex, force) catch |err| {
        fatal(io, "failed to write '{s}': {s} (use --force to overwrite)", .{ key_path, @errorName(err) });
    };
    stdx.fs.writeFilePublic(io, pub_path, &pk_hex, force) catch |err| {
        fatal(io, "failed to write '{s}': {s}", .{ pub_path, @errorName(err) });
    };

    var out_buf: [1024]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &out_buf);
    try w.interface.print(
        \\Generated Ed25519 {s} keypair:
        \\  key_id:     {s}
        \\  secret_key: {s} (0600)
        \\  public_key: {s}
        \\  pubkey_hex: {s}
        \\
    , .{ prefix, pk_hex[0..16], key_path, pub_path, pk_hex[0..64] });
    if (std.mem.eql(u8, prefix, "controller")) {
        try w.interface.print(
            \\
            \\Quick start (no config file needed):
            \\  beacond -k {s}
            \\  tower health -t 127.0.0.1
            \\
        , .{pub_path});
    }
    try w.interface.flush();
}

fn runHealth(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    args: []const []const u8,
) !void {
    var inv_path_opt: ?[]const u8 = null;
    var key_path_opt: ?[]const u8 = null;
    var target_opt: ?[]const u8 = null;
    var host_opt: ?[]const u8 = null;
    var selector_opt: ?[]const u8 = null;
    var json_out = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--inventory") or std.mem.eql(u8, arg, "-i")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            inv_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--key") or std.mem.eql(u8, arg, "-k")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            key_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--target") or std.mem.eql(u8, arg, "-t")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing node ID or host after {s}", .{arg});
            target_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--host") or std.mem.eql(u8, arg, "-H")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing host[:port] after {s}", .{arg});
            host_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--selector") or std.mem.eql(u8, arg, "-l")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing selector after {s}", .{arg});
            selector_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--json")) {
            json_out = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            var buf: [640]u8 = undefined;
            var w = std.Io.File.stdout().writer(io, &buf);
            try w.interface.writeAll(
                \\Usage: tower health [options]
                \\
                \\Options:
                \\  -i, --inventory <path>       Path to inventory.zon
                \\  -k, --key <path>             Path to controller.key
                \\  -t, --target <node|id@host>  Target node ID, direct <id>@<host[:port]>, or all
                \\  -H, --host <host[:port]>     Connect directly without inventory.zon
                \\  -l, --selector <k=v,...>     Filter nodes by comma-separated labels
                \\      --json                   Output machine-readable JSON
                \\
            );
            try w.interface.flush();
            return;
        } else {
            fatal(io, "unknown health option: {s}", .{arg});
        }
    }

    const resolved = try resolveTargetsAndKey(io, gpa, arena, environ_map, .{
        .inv_path = inv_path_opt,
        .key_path = key_path_opt,
        .target = target_opt,
        .host = host_opt,
        .selector = selector_opt,
    });
    const selected = resolved.nodes;
    const key_pair = resolved.key_pair;

    const results = try arena.alloc(NodeResult, selected.len);
    const slot_arenas = try arena.alloc(std.heap.ArenaAllocator, selected.len);
    for (selected, 0..) |node, idx| {
        results[idx] = .{
            .node_id = node.node_id,
            .ok = false,
            .rtt_ms = 0,
        };
        slot_arenas[idx] = .init(gpa);
    }
    defer {
        for (slot_arenas) |*sa| sa.deinit();
    }

    // Concurrent fan-out capped at max_concurrent_rpcs per wave.
    var offset: usize = 0;
    while (offset < selected.len) {
        const batch_len = @min(proto.max_concurrent_rpcs, selected.len - offset);
        var threads: [proto.max_concurrent_rpcs]?std.Thread = @splat(null);

        for (0..batch_len) |j| {
            const idx = offset + j;
            const job: WorkerJob = .{
                .io = io,
                .slot_arena = &slot_arenas[idx],
                .key_pair = key_pair,
                .node = selected[idx],
                .timeout_ms = resolved.timeout_ms,
                .out = &results[idx],
            };
            threads[j] = std.Thread.spawn(.{}, queryNode, .{job}) catch null;
            if (threads[j] == null) {
                queryNode(job);
            }
        }
        for (0..batch_len) |j| {
            if (threads[j]) |t| t.join();
        }
        offset += batch_len;
    }

    var any_failed = false;
    for (results) |r| {
        if (!r.ok) any_failed = true;
    }

    if (json_out) {
        try printJsonResults(io, arena, results);
    } else {
        try printTableResults(io, arena, results);
    }

    if (any_failed) {
        std.process.exit(1);
    }
}

fn queryNode(job: WorkerJob) void {
    const slot_alloc = job.slot_arena.allocator();

    const start_ms = stdx.time.nowMonotonicMs(job.io);
    const stream = stdx.net.connect(job.io, job.node.host, job.node.port, job.timeout_ms) catch |err| {
        job.out.* = .{
            .node_id = job.node.node_id,
            .ok = false,
            .rtt_ms = stdx.time.nowMonotonicMs(job.io) -| start_ms,
            .err_msg = @errorName(err),
        };
        return;
    };
    defer stream.close(job.io);

    const req = proto.auth.signRequestAlloc(
        job.io,
        slot_alloc,
        job.key_pair,
        job.node.node_id,
        "health.get",
        "{}",
    ) catch |err| {
        job.out.* = .{
            .node_id = job.node.node_id,
            .ok = false,
            .rtt_ms = stdx.time.nowMonotonicMs(job.io) -| start_ms,
            .err_msg = @errorName(err),
        };
        return;
    };

    const req_json = proto.rpc.encodeJsonAlloc(slot_alloc, req) catch |err| {
        job.out.* = .{
            .node_id = job.node.node_id,
            .ok = false,
            .rtt_ms = stdx.time.nowMonotonicMs(job.io) -| start_ms,
            .err_msg = @errorName(err),
        };
        return;
    };

    const write_deadline_ms = if (job.timeout_ms > 0) stdx.time.nowMonotonicMs(job.io) + job.timeout_ms else 0;
    const write_res = if (write_deadline_ms > 0)
        proto.frame.writeFrameDeadline(job.io, stream, .request, 1, req_json, write_deadline_ms)
    else
        proto.frame.writeFrame(job.io, stream, .request, 1, req_json);
    write_res catch |err| {
        job.out.* = .{
            .node_id = job.node.node_id,
            .ok = false,
            .rtt_ms = stdx.time.nowMonotonicMs(job.io) -| start_ms,
            .err_msg = @errorName(err),
        };
        return;
    };

    const read_deadline_ms = if (job.timeout_ms > 0) stdx.time.nowMonotonicMs(job.io) + job.timeout_ms else 0;
    const resp_frame = (if (read_deadline_ms > 0)
        proto.frame.readFrameAllocDeadline(job.io, stream, slot_alloc, read_deadline_ms)
    else
        proto.frame.readFrameAlloc(job.io, stream, slot_alloc)) catch |err| {
        job.out.* = .{
            .node_id = job.node.node_id,
            .ok = false,
            .rtt_ms = stdx.time.nowMonotonicMs(job.io) -| start_ms,
            .err_msg = @errorName(err),
        };
        return;
    };
    const rtt_ms = stdx.time.nowMonotonicMs(job.io) -| start_ms;
    if (!isExpectedResponseRequestId(resp_frame.header, 1)) {
        job.out.* = .{
            .node_id = job.node.node_id,
            .ok = false,
            .rtt_ms = rtt_ms,
            .err_msg = "mismatched request_id",
        };
        return;
    }

    switch (resp_frame.header.frame_type) {
        .response => {
            const parsed = proto.rpc.decodeJsonLeaky(proto.rpc.HealthResponse, slot_alloc, resp_frame.payload) catch |err| {
                job.out.* = .{
                    .node_id = job.node.node_id,
                    .ok = false,
                    .rtt_ms = rtt_ms,
                    .err_msg = @errorName(err),
                };
                return;
            };
            job.out.* = .{
                .node_id = job.node.node_id,
                .ok = true,
                .rtt_ms = rtt_ms,
                .health = parsed,
            };
        },
        .err => {
            const err_payload = proto.rpc.decodeJsonLeaky(proto.rpc.ErrorPayload, slot_alloc, resp_frame.payload) catch {
                job.out.* = .{
                    .node_id = job.node.node_id,
                    .ok = false,
                    .rtt_ms = rtt_ms,
                    .err_msg = "remote error",
                };
                return;
            };
            const formatted = std.fmt.allocPrint(slot_alloc, "{s}: {s}", .{ err_payload.code, err_payload.message }) catch err_payload.code;
            job.out.* = .{
                .node_id = job.node.node_id,
                .ok = false,
                .rtt_ms = rtt_ms,
                .err_msg = formatted,
            };
        },
        else => {
            job.out.* = .{
                .node_id = job.node.node_id,
                .ok = false,
                .rtt_ms = rtt_ms,
                .err_msg = "unexpected frame type",
            };
        },
    }
}

const JsonNodeRow = struct {
    node_id: []const u8,
    ok: bool,
    rtt_ms: u64,
    health: ?proto.rpc.HealthResponse = null,
    @"error": ?[]const u8 = null,
};

fn printJsonResults(io: std.Io, arena: std.mem.Allocator, results: []const NodeResult) !void {
    const rows = try arena.alloc(JsonNodeRow, results.len);
    for (results, 0..) |r, idx| {
        rows[idx] = .{
            .node_id = r.node_id,
            .ok = r.ok,
            .rtt_ms = r.rtt_ms,
            .health = r.health,
            .@"error" = r.err_msg,
        };
    }

    var out: std.Io.Writer.Allocating = .init(arena);
    defer out.deinit();
    try std.json.Stringify.value(rows, .{ .whitespace = .indent_2 }, &out.writer);

    var stdout_buf: [4096]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &stdout_buf);
    try w.interface.writeAll(out.written());
    try w.interface.writeByte('\n');
    try w.interface.flush();
}

const TableRow = struct {
    node: []const u8,
    status: []const u8,
    os_arch: []const u8,
    cpu: []const u8,
    mem: []const u8,
    disk: []const u8,
    uptime: []const u8,
    rtt: []const u8,
};

fn printTableResults(io: std.Io, arena: std.mem.Allocator, results: []const NodeResult) !void {
    const rows = try arena.alloc(TableRow, results.len + 1);
    rows[0] = .{
        .node = "NODE",
        .status = "STATUS",
        .os_arch = "OS/ARCH",
        .cpu = "CPU",
        .mem = "MEMORY",
        .disk = "DISK",
        .uptime = "UPTIME",
        .rtt = "RTT",
    };

    for (results, 0..) |r, idx| {
        const rtt_str = try std.fmt.allocPrint(arena, "{d}ms", .{r.rtt_ms});
        if (r.ok) {
            const h = r.health.?;
            const os_arch = try std.fmt.allocPrint(arena, "{s}/{s}", .{ h.os, h.arch });
            const cpu_str = try std.fmt.allocPrint(arena, "{d}.{d:0>2}%", .{ h.cpu_percent_x100 / 100, h.cpu_percent_x100 % 100 });
            const mem_str = try fmtBytesPairGiB(arena, h.mem_used_bytes, h.mem_total_bytes, false);
            const disk_str = if (h.disks.len > 0)
                try fmtBytesPairGiB(arena, h.disks[0].used_bytes, h.disks[0].total_bytes, true)
            else
                "-";
            const up_str = try fmtUptime(arena, h.uptime_sec);

            rows[idx + 1] = .{
                .node = r.node_id,
                .status = "OK",
                .os_arch = os_arch,
                .cpu = cpu_str,
                .mem = mem_str,
                .disk = disk_str,
                .uptime = up_str,
                .rtt = rtt_str,
            };
        } else {
            const status_str = try std.fmt.allocPrint(arena, "ERR ({s})", .{r.err_msg orelse "unknown"});
            rows[idx + 1] = .{
                .node = r.node_id,
                .status = status_str,
                .os_arch = "-",
                .cpu = "-",
                .mem = "-",
                .disk = "-",
                .uptime = "-",
                .rtt = rtt_str,
            };
        }
    }

    var widths: [8]usize = @splat(0);
    for (rows) |row| {
        const cols = [_][]const u8{ row.node, row.status, row.os_arch, row.cpu, row.mem, row.disk, row.uptime, row.rtt };
        for (cols, 0..) |c, ci| {
            widths[ci] = @max(widths[ci], c.len);
        }
    }

    var stdout_buf: [4096]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &stdout_buf);
    for (rows) |row| {
        const cols = [_][]const u8{ row.node, row.status, row.os_arch, row.cpu, row.mem, row.disk, row.uptime, row.rtt };
        for (cols, 0..) |c, ci| {
            try w.interface.writeAll(c);
            if (ci + 1 < cols.len) {
                const pad = widths[ci] - c.len + 2;
                for (0..pad) |_| try w.interface.writeByte(' ');
            }
        }
        try w.interface.writeByte('\n');
    }
    try w.interface.flush();
}

fn fmtBytesPairGiB(arena: std.mem.Allocator, used: u64, total: u64, with_pct: bool) ![]const u8 {
    const gib: u128 = 1024 * 1024 * 1024;
    const used_tenths: u64 = @intCast((@as(u128, used) * 10) / gib);
    const total_tenths: u64 = @intCast((@as(u128, total) * 10) / gib);
    if (with_pct) {
        const pct: u64 = if (total == 0)
            0
        else
            @intCast(@min((@as(u128, used) * 100) / @as(u128, total), 100));
        return std.fmt.allocPrint(arena, "{d}.{d}/{d}.{d} GiB ({d}%)", .{
            used_tenths / 10,
            used_tenths % 10,
            total_tenths / 10,
            total_tenths % 10,
            pct,
        });
    }
    return std.fmt.allocPrint(arena, "{d}.{d}/{d}.{d} GiB", .{
        used_tenths / 10,
        used_tenths % 10,
        total_tenths / 10,
        total_tenths % 10,
    });
}

fn fmtUptime(arena: std.mem.Allocator, sec: u64) ![]const u8 {
    const days = sec / 86400;
    const hours = (sec % 86400) / 3600;
    const mins = (sec % 3600) / 60;
    if (days > 0) return std.fmt.allocPrint(arena, "{d}d {d}h", .{ days, hours });
    if (hours > 0) return std.fmt.allocPrint(arena, "{d}h {d}m", .{ hours, mins });
    return std.fmt.allocPrint(arena, "{d}m {d}s", .{ mins, sec % 60 });
}

fn logErr(io: std.Io, comptime fmt: []const u8, args: anytype) void {
    var buf: [512]u8 = undefined;
    var w = std.Io.File.stderr().writer(io, &buf);
    w.interface.print(fmt ++ "\n", args) catch return;
    w.interface.flush() catch {};
}

fn fatal(io: std.Io, comptime fmt: []const u8, args: anytype) noreturn {
    logErr(io, "tower: error: " ++ fmt, args);
    std.process.exit(1);
}

fn runExec(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    args: []const []const u8,
) !void {
    var inv_path_opt: ?[]const u8 = null;
    var key_path_opt: ?[]const u8 = null;
    var target_opt: ?[]const u8 = null;
    var host_opt: ?[]const u8 = null;
    var selector_opt: ?[]const u8 = null;
    var cwd_opt: ?[]const u8 = null;
    var timeout_sec: u32 = 0;
    var json_out = false;
    var cmd_argv: []const []const u8 = &.{};
    var saw_separator = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--")) {
            saw_separator = true;
            cmd_argv = args[i + 1 ..];
            break;
        } else if (std.mem.eql(u8, arg, "--inventory") or std.mem.eql(u8, arg, "-i")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            inv_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--key") or std.mem.eql(u8, arg, "-k")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            key_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--target") or std.mem.eql(u8, arg, "-t")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing node ID or host after {s}", .{arg});
            target_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--host") or std.mem.eql(u8, arg, "-H")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing host[:port] after {s}", .{arg});
            host_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--selector") or std.mem.eql(u8, arg, "-l")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing selector after {s}", .{arg});
            selector_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--cwd")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing directory after --cwd", .{});
            cwd_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--timeout")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing seconds after --timeout", .{});
            timeout_sec = std.fmt.parseInt(u32, args[i], 10) catch {
                fatal(io, "invalid --timeout value: {s}", .{args[i]});
            };
            if (timeout_sec > 86_400) {
                fatal(io, "--timeout cannot exceed 86400 seconds", .{});
            }
        } else if (std.mem.eql(u8, arg, "--json")) {
            json_out = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            var buf: [768]u8 = undefined;
            var w = std.Io.File.stdout().writer(io, &buf);
            try w.interface.writeAll(
                \\Usage: tower exec [options] -- <command> [args...]
                \\
                \\Options:
                \\  -i, --inventory <path>       Path to inventory.zon
                \\  -k, --key <path>             Path to controller.key
                \\  -t, --target <node|id@host>  Target node ID, direct <id>@<host[:port]>, or all
                \\  -H, --host <host[:port]>     Connect directly without inventory.zon
                \\  -l, --selector <k=v,...>     Filter nodes by comma-separated labels
                \\      --cwd <dir>              Working directory on the remote node
                \\      --timeout <sec>          Kill remote command tree after <sec> seconds
                \\      --json                   Buffer output and emit structured JSON
                \\
            );
            try w.interface.flush();
            return;
        } else {
            fatal(io, "unknown exec option '{s}' (separate command args with `--`)", .{arg});
        }
    }

    if (!saw_separator or cmd_argv.len == 0) {
        fatal(io, "missing command after `--` (try `tower exec --help`)", .{});
    }

    const resolved = try resolveTargetsAndKey(io, gpa, arena, environ_map, .{
        .inv_path = inv_path_opt,
        .key_path = key_path_opt,
        .target = target_opt,
        .host = host_opt,
        .selector = selector_opt,
    });
    const selected = resolved.nodes;
    const key_pair = resolved.key_pair;

    const params_json = try proto.rpc.encodeJsonAlloc(arena, proto.rpc.ExecRunParams{
        .argv = cmd_argv,
        .cwd = cwd_opt,
        .timeout_sec = timeout_sec,
    });

    const mode: ExecMode = if (json_out)
        .buffered_json
    else if (selected.len == 1)
        .raw_single
    else
        .prefixed_multi;

    const results = try arena.alloc(ExecNodeResult, selected.len);
    const slot_arenas = try arena.alloc(std.heap.ArenaAllocator, selected.len);
    for (selected, 0..) |node, idx| {
        results[idx] = .{ .node_id = node.node_id };
        slot_arenas[idx] = .init(gpa);
    }
    defer {
        for (slot_arenas) |*sa| sa.deinit();
    }

    var output_mutex: std.Io.Mutex = .init;

    var offset: usize = 0;
    while (offset < selected.len) {
        const batch_len = @min(proto.max_concurrent_rpcs, selected.len - offset);
        var threads: [proto.max_concurrent_rpcs]?std.Thread = @splat(null);

        for (0..batch_len) |j| {
            const idx = offset + j;
            const job: ExecJob = .{
                .io = io,
                .gpa = gpa,
                .slot_arena = &slot_arenas[idx],
                .key_pair = key_pair,
                .node = selected[idx],
                .connect_timeout_ms = resolved.timeout_ms,
                .exec_timeout_sec = timeout_sec,
                .params_json = params_json,
                .mode = mode,
                .output_mutex = &output_mutex,
                .out = &results[idx],
            };
            threads[j] = std.Thread.spawn(.{}, execNode, .{job}) catch null;
            if (threads[j] == null) {
                execNode(job);
            }
        }
        for (0..batch_len) |j| {
            if (threads[j]) |t| t.join();
        }
        offset += batch_len;
    }

    if (mode == .buffered_json) {
        try printExecJsonResults(io, arena, results);
        for (results) |r| {
            if (!r.ok or r.timed_out or r.exit_code != 0) std.process.exit(1);
        }
        return;
    }

    if (mode == .raw_single) {
        const r = results[0];
        if (!r.ok) {
            logErr(io, "tower: [{s}] error: {s}", .{ r.node_id, r.err_msg orelse "unknown" });
            std.process.exit(1);
        }
        if (r.timed_out) {
            logErr(io, "tower: [{s}] timed out after {d}s", .{ r.node_id, timeout_sec });
            std.process.exit(124);
        }
        if (r.exit_code != 0) {
            const code: u8 = @intCast(@min(@max(r.exit_code, 1), 255));
            std.process.exit(code);
        }
        return;
    }

    // Multi-node summary for failures / non-zero exits.
    var any_failed = false;
    for (results) |r| {
        if (!r.ok) {
            any_failed = true;
            logErr(io, "tower: [{s}] error: {s}", .{ r.node_id, r.err_msg orelse "unknown" });
        } else if (r.timed_out) {
            any_failed = true;
            logErr(io, "tower: [{s}] timed out after {d}s (exit={d})", .{ r.node_id, timeout_sec, r.exit_code });
        } else if (r.exit_code != 0) {
            any_failed = true;
            logErr(io, "tower: [{s}] exited with code {d}", .{ r.node_id, r.exit_code });
        }
    }
    if (any_failed) {
        std.process.exit(1);
    }
}

fn execNode(job: ExecJob) void {
    const slot_alloc = job.slot_arena.allocator();

    const stream = stdx.net.connect(job.io, job.node.host, job.node.port, job.connect_timeout_ms) catch |err| {
        job.out.* = .{
            .node_id = job.node.node_id,
            .ok = false,
            .err_msg = @errorName(err),
        };
        return;
    };
    defer stream.close(job.io);

    const recv_timeout_ms: u32 = if (job.exec_timeout_sec == 0)
        0
    else
        (job.exec_timeout_sec + 10) * 1000;
    stdx.net.setSendTimeout(stream.socket.handle, job.connect_timeout_ms);
    stdx.net.setRecvTimeout(stream.socket.handle, recv_timeout_ms);

    const req = proto.auth.signRequestAlloc(
        job.io,
        slot_alloc,
        job.key_pair,
        job.node.node_id,
        "exec.run",
        job.params_json,
    ) catch |err| {
        job.out.* = .{
            .node_id = job.node.node_id,
            .ok = false,
            .err_msg = @errorName(err),
        };
        return;
    };

    const req_json = proto.rpc.encodeJsonAlloc(slot_alloc, req) catch |err| {
        job.out.* = .{
            .node_id = job.node.node_id,
            .ok = false,
            .err_msg = @errorName(err),
        };
        return;
    };

    const exec_write_deadline = if (job.connect_timeout_ms > 0) stdx.time.nowMonotonicMs(job.io) + job.connect_timeout_ms else 0;
    const exec_write_res = if (exec_write_deadline > 0)
        proto.frame.writeFrameDeadline(job.io, stream, .request, 1, req_json, exec_write_deadline)
    else
        proto.frame.writeFrame(job.io, stream, .request, 1, req_json);
    exec_write_res catch |err| {
        job.out.* = .{
            .node_id = job.node.node_id,
            .ok = false,
            .err_msg = @errorName(err),
        };
        return;
    };

    var stdout_acc: std.ArrayList(u8) = .empty;
    var stderr_acc: std.ArrayList(u8) = .empty;
    var stdout_truncated = false;
    var stderr_truncated = false;
    var stdout_line: std.ArrayList(u8) = .empty;
    var stderr_line: std.ArrayList(u8) = .empty;

    var frame_arena_impl: std.heap.ArenaAllocator = .init(job.gpa);
    defer frame_arena_impl.deinit();

    const exec_deadline_ms: ?u64 = if (recv_timeout_ms > 0) stdx.time.nowMonotonicMs(job.io) + recv_timeout_ms else null;

    while (true) {
        _ = frame_arena_impl.reset(.retain_capacity);
        const frame_alloc = frame_arena_impl.allocator();
        const frame = (if (exec_deadline_ms) |dl|
            proto.frame.readFrameAllocDeadline(job.io, stream, frame_alloc, dl)
        else
            proto.frame.readFrameAlloc(job.io, stream, frame_alloc)) catch |err| {
            flushPrefixedRemainder(job, .stdout, &stdout_line);
            flushPrefixedRemainder(job, .stderr, &stderr_line);
            job.out.* = .{
                .node_id = job.node.node_id,
                .ok = false,
                .err_msg = @errorName(err),
            };
            return;
        };

        if (!isExpectedResponseRequestId(frame.header, 1)) {
            if (job.mode == .prefixed_multi) {
                flushPrefixedRemainder(job, .stdout, &stdout_line);
                flushPrefixedRemainder(job, .stderr, &stderr_line);
            }
            job.out.* = .{
                .node_id = job.node.node_id,
                .ok = false,
                .err_msg = "mismatched request_id",
            };
            return;
        }

        switch (frame.header.frame_type) {
            .stream_chunk => {
                const chunk = proto.rpc.decodeStreamChunk(frame.payload) catch {
                    job.out.* = .{
                        .node_id = job.node.node_id,
                        .ok = false,
                        .err_msg = "invalid stream chunk",
                    };
                    return;
                };
                switch (job.mode) {
                    .raw_single => {
                        const target_file = switch (chunk.stream) {
                            .stdout => std.Io.File.stdout(),
                            .stderr => std.Io.File.stderr(),
                        };
                        target_file.writeStreamingAll(job.io, chunk.data) catch {};
                    },
                    .prefixed_multi => {
                        const line_buf = switch (chunk.stream) {
                            .stdout => &stdout_line,
                            .stderr => &stderr_line,
                        };
                        emitPrefixedLines(job, slot_alloc, chunk.stream, line_buf, chunk.data);
                    },
                    .buffered_json => {
                        const acc = switch (chunk.stream) {
                            .stdout => &stdout_acc,
                            .stderr => &stderr_acc,
                        };
                        const trunc_flag = switch (chunk.stream) {
                            .stdout => &stdout_truncated,
                            .stderr => &stderr_truncated,
                        };
                        const room = proto.max_frame_bytes -| acc.items.len;
                        if (chunk.data.len > room) {
                            trunc_flag.* = true;
                        }
                        const take = @min(chunk.data.len, room);
                        if (take > 0) {
                            acc.appendSlice(slot_alloc, chunk.data[0..take]) catch {
                                job.out.* = .{
                                    .node_id = job.node.node_id,
                                    .ok = false,
                                    .err_msg = "OutOfMemory",
                                };
                                return;
                            };
                        }
                    },
                }
            },
            .stream_end => {
                if (job.mode == .prefixed_multi) {
                    flushPrefixedRemainder(job, .stdout, &stdout_line);
                    flushPrefixedRemainder(job, .stderr, &stderr_line);
                }
                const end_info = proto.rpc.decodeJsonLeaky(proto.rpc.ExecStreamEnd, frame_alloc, frame.payload) catch {
                    job.out.* = .{
                        .node_id = job.node.node_id,
                        .ok = false,
                        .err_msg = "malformed stream_end payload",
                    };
                    return;
                };
                job.out.* = .{
                    .node_id = job.node.node_id,
                    .ok = true,
                    .exit_code = end_info.exit_code,
                    .duration_ms = end_info.duration_ms,
                    .timed_out = end_info.timed_out,
                    .signal = end_info.signal,
                    .stdout = stdout_acc.items,
                    .stderr = stderr_acc.items,
                    .stdout_truncated = stdout_truncated,
                    .stderr_truncated = stderr_truncated,
                };
                return;
            },
            .err => {
                if (job.mode == .prefixed_multi) {
                    flushPrefixedRemainder(job, .stdout, &stdout_line);
                    flushPrefixedRemainder(job, .stderr, &stderr_line);
                }
                const err_payload = proto.rpc.decodeJsonLeaky(proto.rpc.ErrorPayload, frame_alloc, frame.payload) catch {
                    job.out.* = .{
                        .node_id = job.node.node_id,
                        .ok = false,
                        .err_msg = "remote error",
                    };
                    return;
                };
                const formatted = std.fmt.allocPrint(slot_alloc, "{s}: {s}", .{ err_payload.code, err_payload.message }) catch "remote error";
                job.out.* = .{
                    .node_id = job.node.node_id,
                    .ok = false,
                    .err_msg = formatted,
                };
                return;
            },
            else => {
                job.out.* = .{
                    .node_id = job.node.node_id,
                    .ok = false,
                    .err_msg = "unexpected frame type",
                };
                return;
            },
        }
    }
}

fn emitPrefixedLines(
    job: ExecJob,
    alloc: std.mem.Allocator,
    stream_id: proto.rpc.StreamId,
    line_buf: *std.ArrayList(u8),
    data: []const u8,
) void {
    var rest = data;
    while (std.mem.findScalar(u8, rest, '\n')) |nl_idx| {
        const prefix_part = line_buf.items;
        const line_tail = rest[0 .. nl_idx + 1];

        job.output_mutex.lockUncancelable(job.io);
        defer job.output_mutex.unlock(job.io);

        const target_file = switch (stream_id) {
            .stdout => std.Io.File.stdout(),
            .stderr => std.Io.File.stderr(),
        };
        var buf: [256]u8 = undefined;
        var w = target_file.writer(job.io, &buf);
        w.interface.print("[{s}] ", .{job.node.node_id}) catch {};
        w.interface.writeAll(prefix_part) catch {};
        w.interface.writeAll(line_tail) catch {};
        w.interface.flush() catch {};

        line_buf.clearRetainingCapacity();
        rest = rest[nl_idx + 1 ..];
    }
    while (rest.len > 0) {
        const room = max_prefixed_line_bytes -| line_buf.items.len;
        if (rest.len < room) {
            line_buf.appendSlice(alloc, rest) catch {};
            break;
        }
        const take = @min(rest.len, room);
        if (take > 0) {
            line_buf.appendSlice(alloc, rest[0..take]) catch {};
            rest = rest[take..];
        }
        flushPrefixedRemainder(job, stream_id, line_buf);
    }
}

fn flushPrefixedRemainder(
    job: ExecJob,
    stream_id: proto.rpc.StreamId,
    line_buf: *std.ArrayList(u8),
) void {
    if (line_buf.items.len == 0) return;
    job.output_mutex.lockUncancelable(job.io);
    defer job.output_mutex.unlock(job.io);

    const target_file = switch (stream_id) {
        .stdout => std.Io.File.stdout(),
        .stderr => std.Io.File.stderr(),
    };
    var buf: [256]u8 = undefined;
    var w = target_file.writer(job.io, &buf);
    w.interface.print("[{s}] ", .{job.node.node_id}) catch {};
    w.interface.writeAll(line_buf.items) catch {};
    w.interface.writeByte('\n') catch {};
    w.interface.flush() catch {};
    line_buf.clearRetainingCapacity();
}

const JsonExecRow = struct {
    node_id: []const u8,
    ok: bool,
    exit_code: i32,
    duration_ms: u64,
    timed_out: bool,
    signal: ?u8 = null,
    stdout: []const u8,
    stderr: []const u8,
    stdout_truncated: bool = false,
    stderr_truncated: bool = false,
    @"error": ?[]const u8 = null,
};

fn isExpectedResponseRequestId(hdr: proto.frame.FrameHeader, expected: u32) bool {
    if (hdr.request_id == expected) return true;
    // Allow request_id == 0 on pre-parse server errors such as ERR_BUSY.
    return hdr.frame_type == .err and hdr.request_id == 0;
}

/// Replaces any invalid UTF-8 byte sequences with U+FFFD so JSON stringification always emits valid RFC 8259 UTF-8.
fn sanitizeUtf8Alloc(arena: std.mem.Allocator, raw: []const u8) ![]const u8 {
    if (std.unicode.utf8ValidateSlice(raw)) return raw;
    var out: std.ArrayList(u8) = .empty;
    try out.ensureTotalCapacity(arena, raw.len);
    var i: usize = 0;
    while (i < raw.len) {
        const seq_len = std.unicode.utf8ByteSequenceLength(raw[i]) catch 0;
        if (seq_len > 0 and i + seq_len <= raw.len) {
            if (std.unicode.utf8Decode(raw[i..][0..seq_len])) |_| {
                try out.appendSlice(arena, raw[i..][0..seq_len]);
                i += seq_len;
                continue;
            } else |_| {}
        }
        try out.appendSlice(arena, "\xef\xbf\xbd");
        i += 1;
    }
    return out.toOwnedSlice(arena);
}

fn printExecJsonResults(io: std.Io, arena: std.mem.Allocator, results: []const ExecNodeResult) !void {
    const rows = try arena.alloc(JsonExecRow, results.len);
    for (results, 0..) |r, idx| {
        rows[idx] = .{
            .node_id = r.node_id,
            .ok = r.ok,
            .exit_code = r.exit_code,
            .duration_ms = r.duration_ms,
            .timed_out = r.timed_out,
            .signal = r.signal,
            .stdout = try sanitizeUtf8Alloc(arena, r.stdout),
            .stderr = try sanitizeUtf8Alloc(arena, r.stderr),
            .stdout_truncated = r.stdout_truncated,
            .stderr_truncated = r.stderr_truncated,
            .@"error" = r.err_msg,
        };
    }

    var out: std.Io.Writer.Allocating = .init(arena);
    defer out.deinit();
    try std.json.Stringify.value(rows, .{ .whitespace = .indent_2 }, &out.writer);

    var stdout_buf: [4096]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &stdout_buf);
    try w.interface.writeAll(out.written());
    try w.interface.writeByte('\n');
    try w.interface.flush();
}

fn UnaryOutcome(comptime RespT: type) type {
    return struct {
        node_id: []const u8,
        ok: bool = false,
        rtt_ms: u64 = 0,
        value: ?RespT = null,
        err_msg: ?[]const u8 = null,
    };
}

fn callUnaryNode(
    comptime RespT: type,
    io: std.Io,
    alloc: std.mem.Allocator,
    key_pair: proto.auth.Ed25519.KeyPair,
    node: config.NodeEntry,
    timeout_ms: u32,
    method: []const u8,
    params_json: []const u8,
) UnaryOutcome(RespT) {
    return callUnaryNodeTimeouts(RespT, io, alloc, key_pair, node, timeout_ms, timeout_ms, method, params_json);
}

fn callUnaryNodeTimeouts(
    comptime RespT: type,
    io: std.Io,
    alloc: std.mem.Allocator,
    key_pair: proto.auth.Ed25519.KeyPair,
    node: config.NodeEntry,
    connect_timeout_ms: u32,
    recv_timeout_ms: u32,
    method: []const u8,
    params_json: []const u8,
) UnaryOutcome(RespT) {
    const start_ms = stdx.time.nowMonotonicMs(io);
    const stream = stdx.net.connect(io, node.host, node.port, connect_timeout_ms) catch |err| {
        return .{
            .node_id = node.node_id,
            .rtt_ms = stdx.time.nowMonotonicMs(io) -| start_ms,
            .err_msg = @errorName(err),
        };
    };
    defer stream.close(io);

    if (recv_timeout_ms != connect_timeout_ms) {
        stdx.net.setRecvTimeout(stream.socket.handle, recv_timeout_ms);
    }

    const req = proto.auth.signRequestAlloc(io, alloc, key_pair, node.node_id, method, params_json) catch |err| {
        return .{
            .node_id = node.node_id,
            .rtt_ms = stdx.time.nowMonotonicMs(io) -| start_ms,
            .err_msg = @errorName(err),
        };
    };
    const req_json = proto.rpc.encodeJsonAlloc(alloc, req) catch |err| {
        return .{
            .node_id = node.node_id,
            .rtt_ms = stdx.time.nowMonotonicMs(io) -| start_ms,
            .err_msg = @errorName(err),
        };
    };

    const write_deadline = if (connect_timeout_ms > 0) stdx.time.nowMonotonicMs(io) + connect_timeout_ms else 0;
    const write_res = if (write_deadline > 0)
        proto.frame.writeFrameDeadline(io, stream, .request, 1, req_json, write_deadline)
    else
        proto.frame.writeFrame(io, stream, .request, 1, req_json);
    write_res catch |err| {
        return .{
            .node_id = node.node_id,
            .rtt_ms = stdx.time.nowMonotonicMs(io) -| start_ms,
            .err_msg = @errorName(err),
        };
    };

    const read_deadline = if (recv_timeout_ms > 0) stdx.time.nowMonotonicMs(io) + recv_timeout_ms else 0;
    const resp_frame = (if (read_deadline > 0)
        proto.frame.readFrameAllocDeadline(io, stream, alloc, read_deadline)
    else
        proto.frame.readFrameAlloc(io, stream, alloc)) catch |err| {
        return .{
            .node_id = node.node_id,
            .rtt_ms = stdx.time.nowMonotonicMs(io) -| start_ms,
            .err_msg = @errorName(err),
        };
    };
    const rtt_ms = stdx.time.nowMonotonicMs(io) -| start_ms;
    if (!isExpectedResponseRequestId(resp_frame.header, 1)) {
        return .{ .node_id = node.node_id, .rtt_ms = rtt_ms, .err_msg = "mismatched request_id" };
    }

    switch (resp_frame.header.frame_type) {
        .response => {
            const parsed = proto.rpc.decodeJsonLeaky(RespT, alloc, resp_frame.payload) catch |err| {
                return .{ .node_id = node.node_id, .rtt_ms = rtt_ms, .err_msg = @errorName(err) };
            };
            return .{ .node_id = node.node_id, .ok = true, .rtt_ms = rtt_ms, .value = parsed };
        },
        .err => {
            const err_payload = proto.rpc.decodeJsonLeaky(proto.rpc.ErrorPayload, alloc, resp_frame.payload) catch {
                return .{ .node_id = node.node_id, .rtt_ms = rtt_ms, .err_msg = "remote error" };
            };
            const formatted = std.fmt.allocPrint(alloc, "{s}: {s}", .{ err_payload.code, err_payload.message }) catch err_payload.code;
            return .{ .node_id = node.node_id, .rtt_ms = rtt_ms, .err_msg = formatted };
        },
        else => return .{ .node_id = node.node_id, .rtt_ms = rtt_ms, .err_msg = "unexpected frame type" },
    }
}

fn runContainers(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    args: []const []const u8,
) !void {
    if (args.len == 0) {
        try printContainersUsage(io);
        std.process.exit(1);
    }

    const sub = args[0];
    if (std.mem.eql(u8, sub, "--help") or std.mem.eql(u8, sub, "-h")) {
        try printContainersUsage(io);
        return;
    } else if (std.mem.eql(u8, sub, "ps") or std.mem.eql(u8, sub, "list")) {
        try runContainersPs(io, gpa, arena, environ_map, args[1..]);
    } else if (std.mem.eql(u8, sub, "start") or std.mem.eql(u8, sub, "stop") or std.mem.eql(u8, sub, "restart")) {
        try runContainersAction(io, gpa, arena, environ_map, sub, args[1..]);
    } else if (std.mem.eql(u8, sub, "logs")) {
        try runContainersLogs(io, gpa, arena, environ_map, args[1..]);
    } else {
        fatal(io, "unknown containers subcommand '{s}' (try `tower containers --help`)", .{sub});
    }
}

fn runContainersPs(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    args: []const []const u8,
) !void {
    var inv_path_opt: ?[]const u8 = null;
    var key_path_opt: ?[]const u8 = null;
    var target_opt: ?[]const u8 = null;
    var host_opt: ?[]const u8 = null;
    var selector_opt: ?[]const u8 = null;
    var all = false;
    var json_out = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--inventory") or std.mem.eql(u8, arg, "-i")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            inv_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--key") or std.mem.eql(u8, arg, "-k")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            key_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--target") or std.mem.eql(u8, arg, "-t")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing node ID or host after {s}", .{arg});
            target_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--host") or std.mem.eql(u8, arg, "-H")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing host[:port] after {s}", .{arg});
            host_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--selector") or std.mem.eql(u8, arg, "-l")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing selector after {s}", .{arg});
            selector_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--all") or std.mem.eql(u8, arg, "-a")) {
            all = true;
        } else if (std.mem.eql(u8, arg, "--json")) {
            json_out = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            var buf: [640]u8 = undefined;
            var w = std.Io.File.stdout().writer(io, &buf);
            try w.interface.writeAll(
                \\Usage: tower containers ps [options]
                \\
                \\Options:
                \\  -i, --inventory <path>       Path to inventory.zon
                \\  -k, --key <path>             Path to controller.key
                \\  -t, --target <node|id@host>  Target node ID, direct <id>@<host[:port]>, or all
                \\  -H, --host <host[:port]>     Connect directly without inventory.zon
                \\  -l, --selector <k=v,...>     Filter nodes by comma-separated labels
                \\  -a, --all                    Include stopped/exited containers
                \\      --json                   Output machine-readable JSON
                \\
            );
            try w.interface.flush();
            return;
        } else {
            fatal(io, "unknown containers ps option: {s}", .{arg});
        }
    }

    const resolved = try resolveTargetsAndKey(io, gpa, arena, environ_map, .{
        .inv_path = inv_path_opt,
        .key_path = key_path_opt,
        .target = target_opt,
        .host = host_opt,
        .selector = selector_opt,
    });
    const selected = resolved.nodes;
    const params_json = try proto.rpc.encodeJsonAlloc(arena, proto.rpc.ContainersListParams{ .all = all });

    const Outcome = UnaryOutcome(proto.rpc.ContainersListResponse);
    const results = try arena.alloc(Outcome, selected.len);
    const slot_arenas = try arena.alloc(std.heap.ArenaAllocator, selected.len);
    for (selected, 0..) |node, idx| {
        results[idx] = .{ .node_id = node.node_id };
        slot_arenas[idx] = .init(gpa);
    }
    defer {
        for (slot_arenas) |*sa| sa.deinit();
    }

    const PsJob = struct {
        io: std.Io,
        slot_arena: *std.heap.ArenaAllocator,
        key_pair: proto.auth.Ed25519.KeyPair,
        node: config.NodeEntry,
        timeout_ms: u32,
        params_json: []const u8,
        out: *Outcome,

        fn run(job: @This()) void {
            job.out.* = callUnaryNode(
                proto.rpc.ContainersListResponse,
                job.io,
                job.slot_arena.allocator(),
                job.key_pair,
                job.node,
                job.timeout_ms,
                "containers.list",
                job.params_json,
            );
        }
    };

    var offset: usize = 0;
    while (offset < selected.len) {
        const batch_len = @min(proto.max_concurrent_rpcs, selected.len - offset);
        var threads: [proto.max_concurrent_rpcs]?std.Thread = @splat(null);
        for (0..batch_len) |j| {
            const idx = offset + j;
            const job: PsJob = .{
                .io = io,
                .slot_arena = &slot_arenas[idx],
                .key_pair = resolved.key_pair,
                .node = selected[idx],
                .timeout_ms = resolved.timeout_ms,
                .params_json = params_json,
                .out = &results[idx],
            };
            threads[j] = std.Thread.spawn(.{}, PsJob.run, .{job}) catch null;
            if (threads[j] == null) PsJob.run(job);
        }
        for (0..batch_len) |j| {
            if (threads[j]) |t| t.join();
        }
        offset += batch_len;
    }

    var any_failed = false;
    for (results) |r| {
        if (!r.ok) any_failed = true;
    }

    if (json_out) {
        const JsonPsRow = struct {
            node_id: []const u8,
            ok: bool,
            rtt_ms: u64,
            containers: []const proto.rpc.ContainerInfo,
            @"error": ?[]const u8 = null,
        };
        const rows = try arena.alloc(JsonPsRow, results.len);
        for (results, 0..) |r, idx| {
            rows[idx] = .{
                .node_id = r.node_id,
                .ok = r.ok,
                .rtt_ms = r.rtt_ms,
                .containers = if (r.value) |v| v.containers else &.{},
                .@"error" = r.err_msg,
            };
        }
        var out: std.Io.Writer.Allocating = .init(arena);
        defer out.deinit();
        try std.json.Stringify.value(rows, .{ .whitespace = .indent_2 }, &out.writer);
        var stdout_buf: [4096]u8 = undefined;
        var w = std.Io.File.stdout().writer(io, &stdout_buf);
        try w.interface.writeAll(out.written());
        try w.interface.writeByte('\n');
        try w.interface.flush();
    } else {
        const PsTableRow = struct {
            node: []const u8,
            id: []const u8,
            name: []const u8,
            image: []const u8,
            state: []const u8,
            status: []const u8,
        };
        var rows: std.ArrayList(PsTableRow) = .empty;
        try rows.append(arena, .{
            .node = "NODE",
            .id = "ID",
            .name = "NAME",
            .image = "IMAGE",
            .state = "STATE",
            .status = "STATUS",
        });

        for (results) |r| {
            if (!r.ok) {
                logErr(io, "tower: [{s}] error: {s}", .{ r.node_id, r.err_msg orelse "unknown" });
                continue;
            }
            for (r.value.?.containers) |c| {
                try rows.append(arena, .{
                    .node = r.node_id,
                    .id = c.id,
                    .name = c.name,
                    .image = c.image,
                    .state = c.state,
                    .status = c.status,
                });
            }
        }

        if (rows.items.len > 1) {
            var widths: [6]usize = @splat(0);
            for (rows.items) |row| {
                const cols = [_][]const u8{ row.node, row.id, row.name, row.image, row.state, row.status };
                for (cols, 0..) |c, ci| widths[ci] = @max(widths[ci], c.len);
            }
            var stdout_buf: [4096]u8 = undefined;
            var w = std.Io.File.stdout().writer(io, &stdout_buf);
            for (rows.items) |row| {
                const cols = [_][]const u8{ row.node, row.id, row.name, row.image, row.state, row.status };
                for (cols, 0..) |c, ci| {
                    try w.interface.writeAll(c);
                    if (ci + 1 < cols.len) {
                        const pad = widths[ci] - c.len + 2;
                        for (0..pad) |_| try w.interface.writeByte(' ');
                    }
                }
                try w.interface.writeByte('\n');
            }
            try w.interface.flush();
        } else if (!any_failed) {
            var stdout_buf: [128]u8 = undefined;
            var w = std.Io.File.stdout().writer(io, &stdout_buf);
            try w.interface.writeAll("No containers found.\n");
            try w.interface.flush();
        }
    }

    if (any_failed) std.process.exit(1);
}

fn runContainersAction(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    action: []const u8,
    args: []const []const u8,
) !void {
    var inv_path_opt: ?[]const u8 = null;
    var key_path_opt: ?[]const u8 = null;
    var target_opt: ?[]const u8 = null;
    var host_opt: ?[]const u8 = null;
    var selector_opt: ?[]const u8 = null;
    var timeout_opt: ?u32 = null;
    var json_out = false;
    var container_id_opt: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--inventory") or std.mem.eql(u8, arg, "-i")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            inv_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--key") or std.mem.eql(u8, arg, "-k")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            key_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--target") or std.mem.eql(u8, arg, "-t")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing node ID or host after {s}", .{arg});
            target_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--host") or std.mem.eql(u8, arg, "-H")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing host[:port] after {s}", .{arg});
            host_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--selector") or std.mem.eql(u8, arg, "-l")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing selector after {s}", .{arg});
            selector_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--timeout")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing seconds after --timeout", .{});
            const t = std.fmt.parseInt(u32, args[i], 10) catch fatal(io, "invalid --timeout value: {s}", .{args[i]});
            if (t > 300) fatal(io, "--timeout cannot exceed 300 seconds", .{});
            timeout_opt = t;
        } else if (std.mem.eql(u8, arg, "--json")) {
            json_out = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            var buf: [640]u8 = undefined;
            var w = std.Io.File.stdout().writer(io, &buf);
            try w.interface.print(
                \\Usage: tower containers {s} [options] <container_id_or_name>
                \\
                \\Options:
                \\  -i, --inventory <path>       Path to inventory.zon
                \\  -k, --key <path>             Path to controller.key
                \\  -t, --target <node|id@host>  Target node ID, direct <id>@<host[:port]>, or all
                \\  -H, --host <host[:port]>     Connect directly without inventory.zon
                \\  -l, --selector <k=v,...>     Filter nodes by comma-separated labels
                \\      --timeout <sec>          Graceful stop/restart timeout (0..300)
                \\      --json                   Output machine-readable JSON
                \\
            , .{action});
            try w.interface.flush();
            return;
        } else if (std.mem.startsWith(u8, arg, "-")) {
            fatal(io, "unknown containers {s} option: {s}", .{ action, arg });
        } else {
            if (container_id_opt != null) fatal(io, "unexpected extra argument: {s}", .{arg});
            container_id_opt = arg;
        }
    }

    const container_id = container_id_opt orelse fatal(io, "missing container ID or name", .{});
    const resolved = try resolveTargetsAndKey(io, gpa, arena, environ_map, .{
        .inv_path = inv_path_opt,
        .key_path = key_path_opt,
        .target = target_opt,
        .host = host_opt,
        .selector = selector_opt,
    });
    const selected = resolved.nodes;

    const params_json = try proto.rpc.encodeJsonAlloc(arena, proto.rpc.ContainersActionParams{
        .id = container_id,
        .action = action,
        .timeout_sec = timeout_opt,
    });
    const rpc_timeout_ms: u32 = if (timeout_opt) |t|
        @max(resolved.timeout_ms, (t + 10) * 1000)
    else
        @max(resolved.timeout_ms, 15_000);

    const Outcome = UnaryOutcome(proto.rpc.ContainersActionResponse);
    const results = try arena.alloc(Outcome, selected.len);
    const slot_arenas = try arena.alloc(std.heap.ArenaAllocator, selected.len);
    for (selected, 0..) |node, idx| {
        results[idx] = .{ .node_id = node.node_id };
        slot_arenas[idx] = .init(gpa);
    }
    defer {
        for (slot_arenas) |*sa| sa.deinit();
    }

    const ActionJob = struct {
        io: std.Io,
        slot_arena: *std.heap.ArenaAllocator,
        key_pair: proto.auth.Ed25519.KeyPair,
        node: config.NodeEntry,
        timeout_ms: u32,
        params_json: []const u8,
        out: *Outcome,

        fn run(job: @This()) void {
            job.out.* = callUnaryNode(
                proto.rpc.ContainersActionResponse,
                job.io,
                job.slot_arena.allocator(),
                job.key_pair,
                job.node,
                job.timeout_ms,
                "containers.action",
                job.params_json,
            );
        }
    };

    var offset: usize = 0;
    while (offset < selected.len) {
        const batch_len = @min(proto.max_concurrent_rpcs, selected.len - offset);
        var threads: [proto.max_concurrent_rpcs]?std.Thread = @splat(null);
        for (0..batch_len) |j| {
            const idx = offset + j;
            const job: ActionJob = .{
                .io = io,
                .slot_arena = &slot_arenas[idx],
                .key_pair = resolved.key_pair,
                .node = selected[idx],
                .timeout_ms = rpc_timeout_ms,
                .params_json = params_json,
                .out = &results[idx],
            };
            threads[j] = std.Thread.spawn(.{}, ActionJob.run, .{job}) catch null;
            if (threads[j] == null) ActionJob.run(job);
        }
        for (0..batch_len) |j| {
            if (threads[j]) |t| t.join();
        }
        offset += batch_len;
    }

    var any_failed = false;
    for (results) |r| {
        if (!r.ok) any_failed = true;
    }

    if (json_out) {
        const JsonActionRow = struct {
            node_id: []const u8,
            ok: bool,
            rtt_ms: u64,
            status: ?[]const u8 = null,
            @"error": ?[]const u8 = null,
        };
        const rows = try arena.alloc(JsonActionRow, results.len);
        for (results, 0..) |r, idx| {
            rows[idx] = .{
                .node_id = r.node_id,
                .ok = r.ok,
                .rtt_ms = r.rtt_ms,
                .status = if (r.value) |v| v.status else null,
                .@"error" = r.err_msg,
            };
        }
        var out: std.Io.Writer.Allocating = .init(arena);
        defer out.deinit();
        try std.json.Stringify.value(rows, .{ .whitespace = .indent_2 }, &out.writer);
        var stdout_buf: [4096]u8 = undefined;
        var w = std.Io.File.stdout().writer(io, &stdout_buf);
        try w.interface.writeAll(out.written());
        try w.interface.writeByte('\n');
        try w.interface.flush();
    } else {
        var stdout_buf: [1024]u8 = undefined;
        var w = std.Io.File.stdout().writer(io, &stdout_buf);
        for (results) |r| {
            if (r.ok) {
                try w.interface.print("[{s}] {s} {s}: {s}\n", .{ r.node_id, action, container_id, r.value.?.status });
            } else {
                logErr(io, "tower: [{s}] {s} {s} failed: {s}", .{ r.node_id, action, container_id, r.err_msg orelse "unknown" });
            }
        }
        try w.interface.flush();
    }

    if (any_failed) std.process.exit(1);
}

fn runContainersLogs(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    args: []const []const u8,
) !void {
    var inv_path_opt: ?[]const u8 = null;
    var key_path_opt: ?[]const u8 = null;
    var target_opt: ?[]const u8 = null;
    var host_opt: ?[]const u8 = null;
    var selector_opt: ?[]const u8 = null;
    var tail_opt: ?u32 = 100;
    var follow = false;
    var timestamps = false;
    var container_id_opt: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--inventory") or std.mem.eql(u8, arg, "-i")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            inv_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--key") or std.mem.eql(u8, arg, "-k")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            key_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--target") or std.mem.eql(u8, arg, "-t")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing node ID or host after {s}", .{arg});
            target_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--host") or std.mem.eql(u8, arg, "-H")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing host[:port] after {s}", .{arg});
            host_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--selector") or std.mem.eql(u8, arg, "-l")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing selector after {s}", .{arg});
            selector_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--tail")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing count or 'all' after --tail", .{});
            if (std.mem.eql(u8, arg, "all")) {
                tail_opt = null;
            } else {
                const n = std.fmt.parseInt(u32, args[i], 10) catch fatal(io, "invalid --tail value: {s}", .{args[i]});
                if (n > 100_000) fatal(io, "--tail cannot exceed 100000", .{});
                tail_opt = n;
            }
        } else if (std.mem.eql(u8, arg, "--follow") or std.mem.eql(u8, arg, "-f")) {
            follow = true;
        } else if (std.mem.eql(u8, arg, "--timestamps")) {
            timestamps = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            var buf: [640]u8 = undefined;
            var w = std.Io.File.stdout().writer(io, &buf);
            try w.interface.writeAll(
                \\Usage: tower containers logs [options] <container_id_or_name>
                \\
                \\Options:
                \\  -i, --inventory <path>       Path to inventory.zon
                \\  -k, --key <path>             Path to controller.key
                \\  -t, --target <node|id@host>  Target node ID or direct <id>@<host[:port]>
                \\  -H, --host <host[:port]>     Connect directly without inventory.zon
                \\  -l, --selector <k=v,...>     Filter nodes by comma-separated labels
                \\      --tail <N|all>           Number of trailing lines (default: 100)
                \\  -f, --follow                 Stream new log output until interrupted
                \\      --timestamps             Include RFC3339 timestamps
                \\
            );
            try w.interface.flush();
            return;
        } else if (std.mem.startsWith(u8, arg, "-")) {
            fatal(io, "unknown containers logs option: {s}", .{arg});
        } else {
            if (container_id_opt != null) fatal(io, "unexpected extra argument: {s}", .{arg});
            container_id_opt = arg;
        }
    }

    const container_id = container_id_opt orelse fatal(io, "missing container ID or name", .{});
    const resolved = try resolveTargetsAndKey(io, gpa, arena, environ_map, .{
        .inv_path = inv_path_opt,
        .key_path = key_path_opt,
        .target = target_opt,
        .host = host_opt,
        .selector = selector_opt,
    });
    const selected = resolved.nodes;
    if (selected.len != 1) {
        fatal(io, "`tower containers logs` requires a single target node (use -t <node_id>; matched {d} nodes)", .{selected.len});
    }
    const node = selected[0];

    const params_json = try proto.rpc.encodeJsonAlloc(arena, proto.rpc.ContainersLogsParams{
        .id = container_id,
        .tail = tail_opt,
        .follow = follow,
        .timestamps = timestamps,
    });

    const stream = stdx.net.connect(io, node.host, node.port, resolved.timeout_ms) catch |err| {
        fatal(io, "[{s}] connect failed: {s}", .{ node.node_id, @errorName(err) });
    };
    defer stream.close(io);

    stdx.net.setSendTimeout(stream.socket.handle, resolved.timeout_ms);
    stdx.net.setRecvTimeout(stream.socket.handle, if (follow) 0 else 30_000);

    const req = try proto.auth.signRequestAlloc(io, arena, resolved.key_pair, node.node_id, "containers.logs", params_json);
    const req_json = try proto.rpc.encodeJsonAlloc(arena, req);
    const logs_write_deadline = if (resolved.timeout_ms > 0) stdx.time.nowMonotonicMs(io) + resolved.timeout_ms else 0;
    const logs_write_res = if (logs_write_deadline > 0)
        proto.frame.writeFrameDeadline(io, stream, .request, 1, req_json, logs_write_deadline)
    else
        proto.frame.writeFrame(io, stream, .request, 1, req_json);
    logs_write_res catch |err| {
        fatal(io, "[{s}] write failed: {s}", .{ node.node_id, @errorName(err) });
    };

    var frame_arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer frame_arena_impl.deinit();

    while (true) {
        _ = frame_arena_impl.reset(.retain_capacity);
        const frame = (if (follow)
            proto.frame.readFrameAlloc(io, stream, frame_arena_impl.allocator())
        else
            proto.frame.readFrameAllocDeadline(io, stream, frame_arena_impl.allocator(), stdx.time.nowMonotonicMs(io) + 30_000)) catch |err| {
            fatal(io, "[{s}] stream error: {s}", .{ node.node_id, @errorName(err) });
        };

        if (!isExpectedResponseRequestId(frame.header, 1)) {
            fatal(io, "[{s}] mismatched request_id", .{node.node_id});
        }

        switch (frame.header.frame_type) {
            .stream_chunk => {
                const chunk = proto.rpc.decodeStreamChunk(frame.payload) catch {
                    fatal(io, "[{s}] invalid stream chunk", .{node.node_id});
                };
                const target_file = switch (chunk.stream) {
                    .stdout => std.Io.File.stdout(),
                    .stderr => std.Io.File.stderr(),
                };
                target_file.writeStreamingAll(io, chunk.data) catch {};
            },
            .stream_end => return,
            .err => {
                const err_payload = proto.rpc.decodeJsonLeaky(proto.rpc.ErrorPayload, frame_arena_impl.allocator(), frame.payload) catch {
                    fatal(io, "[{s}] remote error", .{node.node_id});
                };
                fatal(io, "[{s}] {s}: {s}", .{ node.node_id, err_payload.code, err_payload.message });
            },
            else => fatal(io, "[{s}] unexpected frame type", .{node.node_id}),
        }
    }
}

fn printContainersUsage(io: std.Io) !void {
    var buf: [512]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &buf);
    try w.interface.writeAll(
        \\Usage: tower containers <subcommand> [options]
        \\
        \\Subcommands:
        \\  ps        List containers across Linux Beacon nodes (alias: list)
        \\  start     Start a container
        \\  stop      Stop a container
        \\  restart   Restart a container
        \\  logs      Stream logs from a container on a single node
        \\
    );
    try w.interface.flush();
}

fn runRelease(
    io: std.Io,
    arena: std.mem.Allocator,
    args: []const []const u8,
) !void {
    if (args.len == 0) {
        try printReleaseUsage(io);
        std.process.exit(1);
    }

    const sub = args[0];
    if (std.mem.eql(u8, sub, "--help") or std.mem.eql(u8, sub, "-h")) {
        try printReleaseUsage(io);
        return;
    } else if (std.mem.eql(u8, sub, "sign")) {
        try runReleaseSign(io, arena, args[1..]);
    } else {
        fatal(io, "unknown release subcommand '{s}' (try `tower release --help`)", .{sub});
    }
}

fn runReleaseSign(
    io: std.Io,
    arena: std.mem.Allocator,
    args: []const []const u8,
) !void {
    var dir_path: []const u8 = "zig-out/release";
    var version_opt: ?[]const u8 = null;
    var base_url_opt: ?[]const u8 = null;
    var key_path_opt: ?[]const u8 = null;
    var out_dir_opt: ?[]const u8 = null;
    var custom_targets: std.ArrayList(updater.CanonicalTarget) = .empty;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--dir") or std.mem.eql(u8, arg, "-d")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            dir_path = args[i];
        } else if (std.mem.eql(u8, arg, "--version") or std.mem.eql(u8, arg, "-v")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing version after {s}", .{arg});
            version_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--base-url") or std.mem.eql(u8, arg, "-u")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing URL after {s}", .{arg});
            base_url_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--key") or std.mem.eql(u8, arg, "-k")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing key path after {s}", .{arg});
            key_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--out") or std.mem.eql(u8, arg, "-o")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing output dir after {s}", .{arg});
            out_dir_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--target")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing <target=filename> after --target", .{});
            const eq_idx = std.mem.findScalar(u8, args[i], '=') orelse {
                fatal(io, "invalid --target '{s}' (expected <target=filename>)", .{args[i]});
            };
            const t_name = args[i][0..eq_idx];
            const f_name = args[i][eq_idx + 1 ..];
            if (t_name.len == 0 or f_name.len == 0) {
                fatal(io, "invalid --target '{s}' (empty name or filename)", .{args[i]});
            }
            try custom_targets.append(arena, .{ .target = t_name, .filename = f_name });
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            var buf: [640]u8 = undefined;
            var w = std.Io.File.stdout().writer(io, &buf);
            try w.interface.writeAll(
                \\Usage: tower release sign [options]
                \\
                \\Options:
                \\  -d, --dir <dir>              Directory containing beacond-<target> binaries (default: zig-out/release)
                \\  -v, --version <semver>       Release semantic version (required, e.g. 0.2.0)
                \\  -u, --base-url <url>         Public HTTP(S) base URL serving the binaries (required)
                \\  -k, --key <path>             Path to Ed25519 release secret key (required)
                \\  -o, --out <dir>              Directory to write manifest.json and manifest.json.sig (default: --dir)
                \\      --target <name=file>     Explicit target mapping (repeatable; skips auto-scan)
                \\
            );
            try w.interface.flush();
            return;
        } else {
            fatal(io, "unknown release sign option: {s}", .{arg});
        }
    }

    const version_str = version_opt orelse fatal(io, "missing required --version", .{});
    _ = std.SemanticVersion.parse(version_str) catch {
        fatal(io, "invalid --version '{s}' (must be SemVer 2.0.0, e.g. 0.2.0)", .{version_str});
    };

    const raw_base_url = base_url_opt orelse fatal(io, "missing required --base-url", .{});
    updater.validateHttpUrl(raw_base_url) catch {
        fatal(io, "invalid --base-url '{s}' (must be http:// or https://)", .{raw_base_url});
    };
    const base_url = std.mem.trimEnd(u8, raw_base_url, "/");

    const key_path = key_path_opt orelse fatal(io, "missing required --key", .{});
    const key_hex = stdx.fs.readFileAllocZ(io, arena, key_path, 4096) catch |err| {
        fatal(io, "failed to read release key '{s}': {s}", .{ key_path, @errorName(err) });
    };
    const key_pair = proto.auth.decodeKeyPairHex(key_hex) catch |err| {
        fatal(io, "invalid release key '{s}': {s}", .{ key_path, @errorName(err) });
    };

    const candidates: []const updater.CanonicalTarget = if (custom_targets.items.len > 0)
        custom_targets.items
    else
        &updater.canonical_targets;

    var entries: std.ArrayList(updater.ReleaseTargetEntry) = .empty;
    for (candidates) |ct| {
        const bin_path = try std.fs.path.join(arena, &.{ dir_path, ct.filename });
        if (!stdx.fs.fileExists(io, bin_path)) {
            if (custom_targets.items.len > 0) {
                fatal(io, "binary not found for target '{s}': {s}", .{ ct.target, bin_path });
            }
            continue;
        }
        const info = updater.hashFileSha256(io, bin_path) catch |err| {
            fatal(io, "failed to hash '{s}': {s}", .{ bin_path, @errorName(err) });
        };
        const sha_buf = try arena.alloc(u8, 64);
        _ = stdx.hex.encodeLower(&info.digest, sha_buf);
        const target_url = try std.fmt.allocPrint(arena, "{s}/{s}", .{ base_url, ct.filename });
        updater.validateHttpUrl(target_url) catch {
            fatal(io, "target URL exceeds limits or is invalid: {s}", .{target_url});
        };
        try entries.append(arena, .{
            .target = ct.target,
            .url = target_url,
            .sha256 = sha_buf,
            .size = info.size,
        });
    }

    if (entries.items.len == 0) {
        fatal(io, "no target binaries found in '{s}'", .{dir_path});
    }

    const manifest: updater.ReleaseManifest = .{
        .version = version_str,
        .targets = entries.items,
    };

    var out: std.Io.Writer.Allocating = .init(arena);
    defer out.deinit();
    try std.json.Stringify.value(manifest, .{ .whitespace = .indent_2 }, &out.writer);
    try out.writer.writeByte('\n');
    const manifest_bytes = out.written();

    const sig_hex = try updater.signManifestAlloc(arena, key_pair, manifest_bytes);
    var sig_file_bytes: [129]u8 = undefined;
    @memcpy(sig_file_bytes[0..128], &sig_hex);
    sig_file_bytes[128] = '\n';

    const out_dir = out_dir_opt orelse dir_path;
    const manifest_path = try std.fs.path.join(arena, &.{ out_dir, "manifest.json" });
    const sig_path = try std.fs.path.join(arena, &.{ out_dir, "manifest.json.sig" });

    stdx.fs.writeFilePublic(io, manifest_path, manifest_bytes, true) catch |err| {
        fatal(io, "failed to write '{s}': {s}", .{ manifest_path, @errorName(err) });
    };
    stdx.fs.writeFilePublic(io, sig_path, &sig_file_bytes, true) catch |err| {
        fatal(io, "failed to write '{s}': {s}", .{ sig_path, @errorName(err) });
    };

    var pk_hex: [64]u8 = undefined;
    _ = stdx.hex.encodeLower(&key_pair.public_key.toBytes(), &pk_hex);

    var stdout_buf: [1024]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &stdout_buf);
    try w.interface.print(
        \\Signed release manifest:
        \\  version:        {s}
        \\  release_key_id: {s}
        \\  targets:        {d}
        \\  manifest:       {s}
        \\  signature:      {s}
        \\
    , .{ version_str, pk_hex[0..16], entries.items.len, manifest_path, sig_path });
    try w.interface.flush();
}

fn printReleaseUsage(io: std.Io) !void {
    var buf: [512]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &buf);
    try w.interface.writeAll(
        \\Usage: tower release <subcommand> [options]
        \\
        \\Subcommands:
        \\  sign      Generate and Ed25519-sign manifest.json for a release directory
        \\
    );
    try w.interface.flush();
}

fn runUpdate(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    args: []const []const u8,
) !void {
    var inv_path_opt: ?[]const u8 = null;
    var key_path_opt: ?[]const u8 = null;
    var target_opt: ?[]const u8 = null;
    var host_opt: ?[]const u8 = null;
    var selector_opt: ?[]const u8 = null;
    var manifest_url_opt: ?[]const u8 = null;
    var sig_url_opt: ?[]const u8 = null;
    var force = false;
    var timeout_sec: u32 = 120;
    var json_out = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--inventory") or std.mem.eql(u8, arg, "-i")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            inv_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--key") or std.mem.eql(u8, arg, "-k")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            key_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--target") or std.mem.eql(u8, arg, "-t")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing node ID or host after {s}", .{arg});
            target_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--host") or std.mem.eql(u8, arg, "-H")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing host[:port] after {s}", .{arg});
            host_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--selector") or std.mem.eql(u8, arg, "-l")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing selector after {s}", .{arg});
            selector_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--manifest-url") or std.mem.eql(u8, arg, "-m")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing URL after {s}", .{arg});
            manifest_url_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--sig-url")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing URL after --sig-url", .{});
            sig_url_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--force") or std.mem.eql(u8, arg, "-f")) {
            force = true;
        } else if (std.mem.eql(u8, arg, "--timeout")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing seconds after --timeout", .{});
            const t = std.fmt.parseInt(u32, args[i], 10) catch fatal(io, "invalid --timeout value: {s}", .{args[i]});
            if (t == 0 or t > 3600) fatal(io, "--timeout must be between 1 and 3600 seconds", .{});
            timeout_sec = t;
        } else if (std.mem.eql(u8, arg, "--json")) {
            json_out = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            var buf: [768]u8 = undefined;
            var w = std.Io.File.stdout().writer(io, &buf);
            try w.interface.writeAll(
                \\Usage: tower update [options]
                \\
                \\Options:
                \\  -i, --inventory <path>       Path to inventory.zon
                \\  -k, --key <path>             Path to controller.key
                \\  -t, --target <node|id@host>  Target node ID, direct <id>@<host[:port]>, or all
                \\  -H, --host <host[:port]>     Connect directly without inventory.zon
                \\  -l, --selector <k=v,...>     Filter nodes by comma-separated labels
                \\  -m, --manifest-url <url>     HTTP(S) URL of signed release manifest.json (required)
                \\      --sig-url <url>          Optional override URL for manifest.json.sig
                \\      --force                  Allow same-version or downgrade updates
                \\      --timeout <sec>          Per-node RPC timeout in seconds (1..3600, default: 120)
                \\      --json                   Output machine-readable JSON
                \\
            );
            try w.interface.flush();
            return;
        } else {
            fatal(io, "unknown update option: {s}", .{arg});
        }
    }

    const manifest_url = manifest_url_opt orelse fatal(io, "missing required --manifest-url", .{});
    updater.validateHttpUrl(manifest_url) catch {
        fatal(io, "invalid --manifest-url '{s}' (must be http:// or https://)", .{manifest_url});
    };
    if (sig_url_opt) |su| {
        updater.validateHttpUrl(su) catch {
            fatal(io, "invalid --sig-url '{s}' (must be http:// or https://)", .{su});
        };
    }

    const resolved = try resolveTargetsAndKey(io, gpa, arena, environ_map, .{
        .inv_path = inv_path_opt,
        .key_path = key_path_opt,
        .target = target_opt,
        .host = host_opt,
        .selector = selector_opt,
    });
    const selected = resolved.nodes;

    const params_json = try proto.rpc.encodeJsonAlloc(arena, proto.rpc.AgentUpdateParams{
        .manifest_url = manifest_url,
        .sig_url = sig_url_opt,
        .force = force,
    });
    const recv_timeout_ms: u32 = @max(resolved.timeout_ms, timeout_sec * 1000);

    const Outcome = UnaryOutcome(proto.rpc.AgentUpdateResponse);
    const results = try arena.alloc(Outcome, selected.len);
    const slot_arenas = try arena.alloc(std.heap.ArenaAllocator, selected.len);
    for (selected, 0..) |node, idx| {
        results[idx] = .{ .node_id = node.node_id };
        slot_arenas[idx] = .init(gpa);
    }
    defer {
        for (slot_arenas) |*sa| sa.deinit();
    }

    const UpdateJob = struct {
        io: std.Io,
        slot_arena: *std.heap.ArenaAllocator,
        key_pair: proto.auth.Ed25519.KeyPair,
        node: config.NodeEntry,
        connect_timeout_ms: u32,
        recv_timeout_ms: u32,
        params_json: []const u8,
        out: *Outcome,

        fn run(job: @This()) void {
            job.out.* = callUnaryNodeTimeouts(
                proto.rpc.AgentUpdateResponse,
                job.io,
                job.slot_arena.allocator(),
                job.key_pair,
                job.node,
                job.connect_timeout_ms,
                job.recv_timeout_ms,
                "agent.update",
                job.params_json,
            );
        }
    };

    var offset: usize = 0;
    while (offset < selected.len) {
        const batch_len = @min(proto.max_concurrent_rpcs, selected.len - offset);
        var threads: [proto.max_concurrent_rpcs]?std.Thread = @splat(null);
        for (0..batch_len) |j| {
            const idx = offset + j;
            const job: UpdateJob = .{
                .io = io,
                .slot_arena = &slot_arenas[idx],
                .key_pair = resolved.key_pair,
                .node = selected[idx],
                .connect_timeout_ms = resolved.timeout_ms,
                .recv_timeout_ms = recv_timeout_ms,
                .params_json = params_json,
                .out = &results[idx],
            };
            threads[j] = std.Thread.spawn(.{}, UpdateJob.run, .{job}) catch null;
            if (threads[j] == null) UpdateJob.run(job);
        }
        for (0..batch_len) |j| {
            if (threads[j]) |t| t.join();
        }
        offset += batch_len;
    }

    var any_failed = false;
    for (results) |r| {
        if (!r.ok) any_failed = true;
    }

    if (json_out) {
        const JsonUpdateRow = struct {
            node_id: []const u8,
            ok: bool,
            rtt_ms: u64,
            old_version: ?[]const u8 = null,
            new_version: ?[]const u8 = null,
            target: ?[]const u8 = null,
            restarting: ?bool = null,
            @"error": ?[]const u8 = null,
        };
        const rows = try arena.alloc(JsonUpdateRow, results.len);
        for (results, 0..) |r, idx| {
            rows[idx] = .{
                .node_id = r.node_id,
                .ok = r.ok,
                .rtt_ms = r.rtt_ms,
                .old_version = if (r.value) |v| v.old_version else null,
                .new_version = if (r.value) |v| v.new_version else null,
                .target = if (r.value) |v| v.target else null,
                .restarting = if (r.value) |v| v.restarting else null,
                .@"error" = r.err_msg,
            };
        }
        var out: std.Io.Writer.Allocating = .init(arena);
        defer out.deinit();
        try std.json.Stringify.value(rows, .{ .whitespace = .indent_2 }, &out.writer);
        var stdout_buf: [4096]u8 = undefined;
        var w = std.Io.File.stdout().writer(io, &stdout_buf);
        try w.interface.writeAll(out.written());
        try w.interface.writeByte('\n');
        try w.interface.flush();
    } else {
        const UpdateRow = struct {
            node: []const u8,
            status: []const u8,
            version: []const u8,
            target: []const u8,
            rtt: []const u8,
        };
        const rows = try arena.alloc(UpdateRow, results.len + 1);
        rows[0] = .{
            .node = "NODE",
            .status = "STATUS",
            .version = "VERSION",
            .target = "TARGET",
            .rtt = "RTT",
        };
        for (results, 0..) |r, idx| {
            const rtt_str = try std.fmt.allocPrint(arena, "{d}ms", .{r.rtt_ms});
            if (r.ok) {
                const v = r.value.?;
                const status_str = if (v.restarting) "OK (restarting)" else "OK (staged)";
                const ver_str = try std.fmt.allocPrint(arena, "{s} -> {s}", .{ v.old_version, v.new_version });
                rows[idx + 1] = .{
                    .node = r.node_id,
                    .status = status_str,
                    .version = ver_str,
                    .target = v.target,
                    .rtt = rtt_str,
                };
            } else {
                const status_str = try std.fmt.allocPrint(arena, "ERR ({s})", .{r.err_msg orelse "unknown"});
                rows[idx + 1] = .{
                    .node = r.node_id,
                    .status = status_str,
                    .version = "-",
                    .target = "-",
                    .rtt = rtt_str,
                };
            }
        }
        var widths: [5]usize = @splat(0);
        for (rows) |row| {
            const cols = [_][]const u8{ row.node, row.status, row.version, row.target, row.rtt };
            for (cols, 0..) |c, ci| widths[ci] = @max(widths[ci], c.len);
        }
        var stdout_buf: [4096]u8 = undefined;
        var w = std.Io.File.stdout().writer(io, &stdout_buf);
        for (rows) |row| {
            const cols = [_][]const u8{ row.node, row.status, row.version, row.target, row.rtt };
            for (cols, 0..) |c, ci| {
                try w.interface.writeAll(c);
                if (ci + 1 < cols.len) {
                    const pad = widths[ci] - c.len + 2;
                    for (0..pad) |_| try w.interface.writeByte(' ');
                }
            }
            try w.interface.writeByte('\n');
        }
        try w.interface.flush();
    }

    if (any_failed) std.process.exit(1);
}

fn runNode(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    args: []const []const u8,
) !void {
    if (args.len == 0) {
        try printNodeUsage(io);
        std.process.exit(1);
    }

    const sub = args[0];
    if (std.mem.eql(u8, sub, "--help") or std.mem.eql(u8, sub, "-h")) {
        try printNodeUsage(io);
        return;
    } else if (std.mem.eql(u8, sub, "add")) {
        try runNodeAdd(io, gpa, arena, environ_map, args[1..]);
    } else if (std.mem.eql(u8, sub, "ls") or std.mem.eql(u8, sub, "list")) {
        try runNodeList(io, gpa, arena, environ_map, args[1..]);
    } else if (std.mem.eql(u8, sub, "rm") or std.mem.eql(u8, sub, "remove")) {
        try runNodeRemove(io, gpa, arena, environ_map, args[1..]);
    } else {
        fatal(io, "unknown node subcommand '{s}' (try `tower node --help`)", .{sub});
    }
}

fn resolveInventoryPathForWrite(
    io: std.Io,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    inv_path_opt: ?[]const u8,
) ![]const u8 {
    if (inv_path_opt) |raw| {
        return stdx.fs.expandHomeAlloc(arena, environ_map, raw);
    }
    if (stdx.fs.fileExists(io, "inventory.zon")) return "inventory.zon";
    const cfg_dir = stdx.fs.defaultConfigDirAlloc(arena, environ_map) catch {
        fatal(io, "cannot resolve default config directory (pass -i <path>)", .{});
    };
    return std.fs.path.join(arena, &.{ cfg_dir, "inventory.zon" });
}

fn runNodeAdd(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    args: []const []const u8,
) !void {
    var inv_path_opt: ?[]const u8 = null;
    var force = false;
    var labels_list: std.ArrayList(proto.rpc.LabelKV) = .empty;
    var pos_count: usize = 0;
    var node_id_opt: ?[]const u8 = null;
    var host_spec_opt: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--inventory") or std.mem.eql(u8, arg, "-i")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            inv_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--label") or std.mem.eql(u8, arg, "-l")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing k=v label after {s}", .{arg});
            const parsed_lbls = config.parseSelectorAlloc(arena, args[i]) catch {
                fatal(io, "invalid label '{s}' (expected key=value)", .{args[i]});
            };
            try labels_list.appendSlice(arena, parsed_lbls);
        } else if (std.mem.eql(u8, arg, "--force") or std.mem.eql(u8, arg, "-f")) {
            force = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            var buf: [640]u8 = undefined;
            var w = std.Io.File.stdout().writer(io, &buf);
            try w.interface.writeAll(
                \\Usage: tower node add <id> [host[:port]] [options]
                \\
                \\Adds or updates a node in inventory.zon (defaults to ./inventory.zon if present,
                \\otherwise ~/.config/beacon/inventory.zon). If host is omitted, uses <id>.
                \\
                \\Options:
                \\  -l, --label <k=v,...>    Attach label(s) to the node (repeatable)
                \\  -i, --inventory <path>   Path to inventory.zon
                \\  -f, --force              Overwrite existing node with the same ID
                \\  -h, --help               Show this help
                \\
            );
            try w.interface.flush();
            return;
        } else if (std.mem.startsWith(u8, arg, "-")) {
            fatal(io, "unknown node add option: {s}", .{arg});
        } else {
            if (pos_count == 0) {
                node_id_opt = arg;
            } else if (pos_count == 1) {
                host_spec_opt = arg;
            } else {
                fatal(io, "unexpected extra argument: {s}", .{arg});
            }
            pos_count += 1;
        }
    }

    const node_id = node_id_opt orelse fatal(io, "missing <id> (try `tower node add --help`)", .{});
    if (node_id.len == 0 or node_id.len > 64) {
        fatal(io, "invalid node ID '{s}' (must be 1..64 bytes)", .{node_id});
    }

    const addr_spec = host_spec_opt orelse node_id;
    const hp = stdx.net.parseHostPort(addr_spec, config.default_port) catch |err| {
        fatal(io, "invalid host '{s}': {s}", .{ addr_spec, @errorName(err) });
    };
    if (hp.host.len == 0) {
        fatal(io, "invalid host '{s}': empty host", .{addr_spec});
    }

    const new_entry: config.NodeEntry = .{
        .node_id = node_id,
        .host = hp.host,
        .port = hp.port,
        .labels = labels_list.items,
    };

    const inv_path = try resolveInventoryPathForWrite(io, arena, environ_map, inv_path_opt);
    var inv: config.InventoryConfig = if (stdx.fs.fileExists(io, inv_path))
        config.loadInventory(io, gpa, arena, inv_path) catch |err| {
            fatal(io, "failed to load inventory '{s}': {s}", .{ inv_path, @errorName(err) });
        }
    else
        .{};

    var updated_nodes: std.ArrayList(config.NodeEntry) = .empty;
    var replaced = false;
    for (inv.nodes) |existing| {
        if (std.mem.eql(u8, existing.node_id, node_id)) {
            if (!force) {
                fatal(io, "node '{s}' already exists in '{s}' (use --force to update)", .{ node_id, inv_path });
            }
            try updated_nodes.append(arena, new_entry);
            replaced = true;
        } else {
            try updated_nodes.append(arena, existing);
        }
    }
    if (!replaced) {
        try updated_nodes.append(arena, new_entry);
    }
    inv.nodes = updated_nodes.items;

    const zon_bytes = try config.formatInventoryZonAlloc(arena, inv);
    stdx.fs.writeFilePublic(io, inv_path, zon_bytes, true) catch |err| {
        fatal(io, "failed to write '{s}': {s}", .{ inv_path, @errorName(err) });
    };

    var out_buf: [512]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &out_buf);
    const verb = if (replaced) "Updated" else "Added";
    try w.interface.print("{s} node '{s}' ({s}:{d}) in {s}\n", .{ verb, node_id, hp.host, hp.port, inv_path });
    try w.interface.flush();
}

fn runNodeList(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    args: []const []const u8,
) !void {
    var inv_path_opt: ?[]const u8 = null;
    var json_out = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--inventory") or std.mem.eql(u8, arg, "-i")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            inv_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--json")) {
            json_out = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            var buf: [512]u8 = undefined;
            var w = std.Io.File.stdout().writer(io, &buf);
            try w.interface.writeAll(
                \\Usage: tower node ls [options]
                \\
                \\Options:
                \\  -i, --inventory <path>   Path to inventory.zon
                \\      --json               Output machine-readable JSON
                \\  -h, --help               Show this help
                \\
            );
            try w.interface.flush();
            return;
        } else {
            fatal(io, "unknown node ls option: {s}", .{arg});
        }
    }

    const inv_path: ?[]const u8 = if (inv_path_opt) |raw|
        try stdx.fs.expandHomeAlloc(arena, environ_map, raw)
    else
        try findExistingInventoryPath(io, arena, environ_map);

    const nodes: []const config.NodeEntry = if (inv_path) |p| blk: {
        const inv = config.loadInventory(io, gpa, arena, p) catch |err| {
            fatal(io, "failed to load inventory '{s}': {s}", .{ p, @errorName(err) });
        };
        break :blk inv.nodes;
    } else &.{};

    if (json_out) {
        var out: std.Io.Writer.Allocating = .init(arena);
        defer out.deinit();
        try std.json.Stringify.value(nodes, .{ .whitespace = .indent_2 }, &out.writer);
        var stdout_buf: [4096]u8 = undefined;
        var w = std.Io.File.stdout().writer(io, &stdout_buf);
        try w.interface.writeAll(out.written());
        try w.interface.writeByte('\n');
        try w.interface.flush();
        return;
    }

    if (nodes.len == 0) {
        var buf: [128]u8 = undefined;
        var w = std.Io.File.stdout().writer(io, &buf);
        try w.interface.writeAll("No nodes configured.\n");
        try w.interface.flush();
        return;
    }

    const NodeTableRow = struct {
        node: []const u8,
        address: []const u8,
        labels: []const u8,
    };
    const rows = try arena.alloc(NodeTableRow, nodes.len + 1);
    rows[0] = .{ .node = "NODE", .address = "ADDRESS", .labels = "LABELS" };
    for (nodes, 0..) |node, idx| {
        const addr = if (std.mem.findScalar(u8, node.host, ':') != null)
            try std.fmt.allocPrint(arena, "[{s}]:{d}", .{ node.host, node.port })
        else
            try std.fmt.allocPrint(arena, "{s}:{d}", .{ node.host, node.port });

        const labels_str = if (node.labels.len == 0)
            "-"
        else blk: {
            var lb: std.Io.Writer.Allocating = .init(arena);
            defer lb.deinit();
            for (node.labels, 0..) |lbl, li| {
                if (li > 0) try lb.writer.writeByte(',');
                try lb.writer.print("{s}={s}", .{ lbl.key, lbl.value });
            }
            break :blk try arena.dupe(u8, lb.written());
        };
        rows[idx + 1] = .{ .node = node.node_id, .address = addr, .labels = labels_str };
    }

    var widths: [3]usize = @splat(0);
    for (rows) |row| {
        const cols = [_][]const u8{ row.node, row.address, row.labels };
        for (cols, 0..) |c, ci| widths[ci] = @max(widths[ci], c.len);
    }

    var stdout_buf: [4096]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &stdout_buf);
    for (rows) |row| {
        const cols = [_][]const u8{ row.node, row.address, row.labels };
        for (cols, 0..) |c, ci| {
            try w.interface.writeAll(c);
            if (ci + 1 < cols.len) {
                const pad = widths[ci] - c.len + 2;
                for (0..pad) |_| try w.interface.writeByte(' ');
            }
        }
        try w.interface.writeByte('\n');
    }
    try w.interface.flush();
}

fn runNodeRemove(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    args: []const []const u8,
) !void {
    var inv_path_opt: ?[]const u8 = null;
    var node_id_opt: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--inventory") or std.mem.eql(u8, arg, "-i")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            inv_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            var buf: [512]u8 = undefined;
            var w = std.Io.File.stdout().writer(io, &buf);
            try w.interface.writeAll(
                \\Usage: tower node rm <id> [options]
                \\
                \\Options:
                \\  -i, --inventory <path>   Path to inventory.zon
                \\  -h, --help               Show this help
                \\
            );
            try w.interface.flush();
            return;
        } else if (std.mem.startsWith(u8, arg, "-")) {
            fatal(io, "unknown node rm option: {s}", .{arg});
        } else {
            if (node_id_opt != null) fatal(io, "unexpected extra argument: {s}", .{arg});
            node_id_opt = arg;
        }
    }

    const node_id = node_id_opt orelse fatal(io, "missing <id> (try `tower node rm --help`)", .{});
    const inv_path = if (inv_path_opt) |raw|
        try stdx.fs.expandHomeAlloc(arena, environ_map, raw)
    else
        (try findExistingInventoryPath(io, arena, environ_map)) orelse
            fatal(io, "no inventory.zon found", .{});

    var inv = config.loadInventory(io, gpa, arena, inv_path) catch |err| {
        fatal(io, "failed to load inventory '{s}': {s}", .{ inv_path, @errorName(err) });
    };

    var kept: std.ArrayList(config.NodeEntry) = .empty;
    var removed = false;
    for (inv.nodes) |existing| {
        if (std.mem.eql(u8, existing.node_id, node_id)) {
            removed = true;
        } else {
            try kept.append(arena, existing);
        }
    }
    if (!removed) {
        fatal(io, "node '{s}' not found in '{s}'", .{ node_id, inv_path });
    }
    inv.nodes = kept.items;

    const zon_bytes = try config.formatInventoryZonAlloc(arena, inv);
    stdx.fs.writeFilePublic(io, inv_path, zon_bytes, true) catch |err| {
        fatal(io, "failed to write '{s}': {s}", .{ inv_path, @errorName(err) });
    };

    var out_buf: [512]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &out_buf);
    try w.interface.print("Removed node '{s}' from {s}\n", .{ node_id, inv_path });
    try w.interface.flush();
}

fn printNodeUsage(io: std.Io) !void {
    var buf: [512]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &buf);
    try w.interface.writeAll(
        \\Usage: tower node <subcommand> [options]
        \\
        \\Subcommands:
        \\  add     Add or update a node in inventory.zon
        \\  ls      List configured nodes (alias: list)
        \\  rm      Remove a node from inventory.zon (alias: remove)
        \\
    );
    try w.interface.flush();
}

fn printRootUsage(io: std.Io) !void {
    var buf: [640]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &buf);
    try w.interface.writeAll(
        \\Usage: tower <command> [options]
        \\
        \\Commands:
        \\  keygen      Generate an Ed25519 controller or release keypair
        \\  node        Manage saved nodes in inventory.zon (add, ls, rm)
        \\  health      Query health telemetry across Beacon nodes
        \\  exec        Execute a command remotely across Beacon nodes
        \\  containers  Manage Docker containers on Linux Beacon nodes
        \\  update      Roll out signed self-updates across Beacon nodes
        \\  release     Build and sign release manifests
        \\
        \\Options:
        \\  -v, --version   Print version and exit
        \\  -h, --help      Show this help
        \\
    );
    try w.interface.flush();
}

test "table formatters format GiB and uptime cleanly" {
    var arena_impl: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();

    const gib: u64 = 1024 * 1024 * 1024;
    const mem = try fmtBytesPairGiB(arena, 8 * gib + gib / 2, 32 * gib, false);
    try std.testing.expectEqualStrings("8.5/32.0 GiB", mem);

    const disk = try fmtBytesPairGiB(arena, 25 * gib, 100 * gib, true);
    try std.testing.expectEqualStrings("25.0/100.0 GiB (25%)", disk);

    // Extreme u64 values from untrusted telemetry must not overflow.
    const huge = try fmtBytesPairGiB(arena, std.math.maxInt(u64), std.math.maxInt(u64), true);
    try std.testing.expect(std.mem.endsWith(u8, huge, " GiB (100%)"));

    try std.testing.expectEqualStrings("2d 3h", try fmtUptime(arena, 2 * 86400 + 3 * 3600 + 42));
    try std.testing.expectEqualStrings("4h 12m", try fmtUptime(arena, 4 * 3600 + 12 * 60));
    try std.testing.expectEqualStrings("5m 9s", try fmtUptime(arena, 5 * 60 + 9));
}

test "sanitizeUtf8Alloc preserves valid UTF-8 and replaces binary or truncated sequences" {
    var arena_impl: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();

    const valid = "hello 世界\n";
    const same = try sanitizeUtf8Alloc(arena, valid);
    try std.testing.expectEqualStrings(valid, same);

    // Invalid byte 0xff and truncated 3-byte UTF-8 lead 0xe2 0x82.
    const dirty = "ok\xffmid\xe2\x82";
    const cleaned = try sanitizeUtf8Alloc(arena, dirty);
    try std.testing.expect(std.unicode.utf8ValidateSlice(cleaned));
    try std.testing.expectEqualStrings("ok\xef\xbf\xbdmid\xef\xbf\xbd\xef\xbf\xbd", cleaned);

    // Roundtrip through JSON stringify + parse succeeds cleanly.
    const row: JsonExecRow = .{
        .node_id = "n1",
        .ok = true,
        .exit_code = 0,
        .duration_ms = 1,
        .timed_out = false,
        .stdout = cleaned,
        .stderr = "",
        .stdout_truncated = true,
    };
    const json_bytes = try proto.rpc.encodeJsonAlloc(arena, row);
    const parsed = try proto.rpc.decodeJsonLeaky(JsonExecRow, arena, json_bytes);
    try std.testing.expectEqualStrings(cleaned, parsed.stdout);
    try std.testing.expect(parsed.stdout_truncated);
}
