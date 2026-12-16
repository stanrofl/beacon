const std = @import("std");
const builtin = @import("builtin");
const stdx = @import("stdx");
const proto = @import("proto");
const platform = @import("platform");
const updater = @import("updater");
const config = @import("config.zig");

const response_write_timeout_ms: u32 = 10_000;

var g_signal_shutdown: std.atomic.Value(bool) = .init(false);

fn handlePosixTerminationSignal(_: std.posix.SIG) callconv(.c) void {
    g_signal_shutdown.store(true, .release);
}

fn installPosixSignalHandlers() void {
    if (builtin.os.tag == .windows) return;
    g_signal_shutdown.store(false, .release);
    const act: std.posix.Sigaction = .{
        .handler = .{ .handler = handlePosixTerminationSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.TERM, &act, null);
    std.posix.sigaction(.INT, &act, null);
}

const ServerContext = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    cfg: config.ValidatedConfig,
    sampler: *platform.HealthSampler,
    nonce_cache: *proto.auth.NonceCache,
    active_rpcs: std.atomic.Value(usize) = .init(0),
    update_in_progress: std.atomic.Value(bool) = .init(false),
    shutdown_requested: std.atomic.Value(bool) = .init(false),
    no_exit_on_update: bool = false,
    request_read_timeout_ms: u32 = 5000,
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const io = init.io;

    const args = try init.minimal.args.toSlice(arena);
    if (args.len >= 2 and std.mem.eql(u8, args[1], "init")) {
        try runInit(io, arena, init.environ_map, args[2..]);
        return;
    }

    var config_path_opt: ?[]const u8 = null;
    var node_id_opt: ?[]const u8 = null;
    var listen_opt: ?[]const u8 = null;
    var allow_any_listen = false;
    var allow_exec = false;
    var allow_containers = false;
    var no_update = false;
    var docker_socket_opt: ?[]const u8 = null;
    var cli_keys: std.ArrayList([]const u8) = .empty;
    var cli_labels: std.ArrayList([]const u8) = .empty;
    var cli_exec_allow: std.ArrayList([]const u8) = .empty;
    var max_requests: ?u64 = null;
    var no_exit_on_update = false;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--version") or std.mem.eql(u8, arg, "-v")) {
            var out_buf: [256]u8 = undefined;
            var stdout_writer = std.Io.File.stdout().writer(io, &out_buf);
            try stdout_writer.interface.print("beacond {s}\n", .{proto.agent_version});
            try stdout_writer.interface.flush();
            return;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            try printUsage(io);
            return;
        } else if (std.mem.eql(u8, arg, "--config") or std.mem.eql(u8, arg, "-c")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            config_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--key") or std.mem.eql(u8, arg, "-k")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing key or .pub path after {s}", .{arg});
            try cli_keys.append(arena, args[i]);
        } else if (std.mem.eql(u8, arg, "--node-id") or std.mem.eql(u8, arg, "-n")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing node ID after {s}", .{arg});
            node_id_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--listen") or std.mem.eql(u8, arg, "-L")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing address after {s}", .{arg});
            listen_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--allow-any-listen")) {
            allow_any_listen = true;
        } else if (std.mem.eql(u8, arg, "--label") or std.mem.eql(u8, arg, "-l")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing k=v label after {s}", .{arg});
            try appendLabelsArg(io, arena, &cli_labels, args[i]);
        } else if (std.mem.eql(u8, arg, "--allow-exec")) {
            allow_exec = true;
        } else if (std.mem.eql(u8, arg, "--exec-allow")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing executable path after --exec-allow", .{});
            try cli_exec_allow.append(arena, args[i]);
        } else if (std.mem.eql(u8, arg, "--allow-containers")) {
            allow_containers = true;
        } else if (std.mem.eql(u8, arg, "--docker-socket")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after --docker-socket", .{});
            docker_socket_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--no-update")) {
            no_update = true;
        } else if (std.mem.eql(u8, arg, "--max-requests")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing count after --max-requests", .{});
            max_requests = std.fmt.parseInt(u64, args[i], 10) catch {
                fatal(io, "invalid --max-requests value: {s}", .{args[i]});
            };
        } else if (std.mem.eql(u8, arg, "--no-exit-on-update")) {
            no_exit_on_update = true;
        } else {
            fatal(io, "unknown argument: {s}", .{arg});
        }
    }

    const resolved_cfg_path: ?[]const u8 = if (config_path_opt) |cp|
        try stdx.fs.expandHomeAlloc(arena, init.environ_map, cp)
    else if (stdx.fs.fileExists(io, "beacond.zon"))
        "beacond.zon"
    else if (stdx.fs.defaultConfigDirAlloc(arena, init.environ_map)) |cfg_dir| blk: {
        const candidate = try std.fs.path.join(arena, &.{ cfg_dir, "beacond.zon" });
        break :blk if (stdx.fs.fileExists(io, candidate)) candidate else null;
    } else |_| null;

    const file_cfg: config.BeacondFileConfig = if (resolved_cfg_path) |cfg_path|
        config.loadFileConfig(io, gpa, arena, cfg_path) catch |err| {
            fatal(io, "failed to load config '{s}': {s}", .{ cfg_path, @errorName(err) });
        }
    else
        .{};

    const validated_cfg = config.buildAndValidate(io, arena, init.environ_map, file_cfg, .{
        .node_id = node_id_opt,
        .listen = listen_opt,
        .allow_any_listen = allow_any_listen,
        .labels = cli_labels.items,
        .allow_exec = allow_exec,
        .allow_containers = allow_containers,
        .no_update = no_update,
        .exec_allowlist = cli_exec_allow.items,
        .docker_socket = docker_socket_opt,
        .keys = cli_keys.items,
    }) catch |err| {
        if (err == error.NoAuthorizedControllers and resolved_cfg_path == null) {
            fatal(io, "no authorized controller keys configured (no ./beacond.zon or ~/.config/beacon/beacond.zon found); pass -k <pubkey_hex|path.pub> or run `beacond init`", .{});
        }
        if (resolved_cfg_path) |cfg_path| {
            fatal(io, "invalid config '{s}': {s}", .{ cfg_path, @errorName(err) });
        }
        fatal(io, "invalid configuration: {s}", .{@errorName(err)});
    };

    updater.cleanupCurrentExeOldBinary(io, arena);
    installPosixSignalHandlers();

    var sampler = platform.HealthSampler.init(io);
    try sampler.start();
    defer sampler.deinit();

    var nonce_cache = proto.auth.NonceCache.init();

    var server = stdx.net.listen(
        io,
        validated_cfg.listen_host,
        validated_cfg.listen_port,
        validated_cfg.allow_any_listen,
    ) catch |err| {
        fatal(io, "failed to bind {s}:{d}: {s}", .{
            validated_cfg.listen_host,
            validated_cfg.listen_port,
            @errorName(err),
        });
    };
    defer server.deinit(io);

    logErr(io, "beacond v{s} node_id={s} listening={s}:{d}", .{
        proto.agent_version,
        validated_cfg.node_id,
        validated_cfg.listen_host,
        validated_cfg.listen_port,
    });

    var ctx: ServerContext = .{
        .io = io,
        .gpa = gpa,
        .cfg = validated_cfg,
        .sampler = &sampler,
        .nonce_cache = &nonce_cache,
        .no_exit_on_update = no_exit_on_update,
    };

    try serveLoop(&ctx, &server, max_requests);
}

pub fn serveLoop(
    ctx: *ServerContext,
    server: *std.Io.net.Server,
    max_requests: ?u64,
) !void {
    var handled: u64 = 0;
    while (!ctx.shutdown_requested.load(.acquire) and (max_requests == null or handled < max_requests.?)) {
        if (g_signal_shutdown.load(.acquire)) {
            ctx.shutdown_requested.store(true, .release);
            break;
        }
        if (builtin.os.tag != .windows) {
            const ready = stdx.net.waitAcceptReady(server.socket.handle, 100) catch |err| switch (err) {
                error.SystemResources => {
                    stdx.time.sleepMs(ctx.io, 50);
                    continue;
                },
                else => return err,
            };
            if (g_signal_shutdown.load(.acquire)) {
                ctx.shutdown_requested.store(true, .release);
                break;
            }
            if (!ready) continue;
        }

        const stream = server.accept(ctx.io) catch |err| switch (err) {
            error.ConnectionAborted,
            error.BlockedByFirewall,
            error.ProtocolFailure,
            error.WouldBlock,
            => continue,
            error.ProcessFdQuotaExceeded,
            error.SystemFdQuotaExceeded,
            error.SystemResources,
            => {
                logErr(ctx.io, "beacond: transient accept error ({s}); backing off", .{@errorName(err)});
                stdx.time.sleepMs(ctx.io, 50);
                continue;
            },
            else => return err,
        };
        if (g_signal_shutdown.load(.acquire)) {
            ctx.shutdown_requested.store(true, .release);
        }
        if (ctx.shutdown_requested.load(.acquire)) {
            stream.close(ctx.io);
            break;
        }
        handled += 1;

        if (ctx.active_rpcs.load(.acquire) >= proto.max_concurrent_rpcs) {
            const busy_deadline = stdx.time.nowMonotonicMs(ctx.io) + 500;
            sendErrorFrameDeadline(ctx.io, ctx.gpa, stream, 0, "ERR_BUSY", "max concurrent RPC limit reached", busy_deadline);
            stream.shutdown(ctx.io, .send) catch {};
            stream.close(ctx.io);
            continue;
        }

        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const thread = std.Thread.spawn(.{}, workerEntry, .{ ctx, stream }) catch {
            _ = ctx.active_rpcs.fetchSub(1, .acq_rel);
            const err_deadline = stdx.time.nowMonotonicMs(ctx.io) + 500;
            sendErrorFrameDeadline(ctx.io, ctx.gpa, stream, 0, "ERR_INTERNAL", "failed to spawn worker thread", err_deadline);
            stream.shutdown(ctx.io, .send) catch {};
            stream.close(ctx.io);
            continue;
        };
        thread.detach();
    }

    // Wait for all active worker threads before returning and destroying sampler/cache.
    // On shutdown (agent.update), bound the drain wait; if a worker still refuses to exit,
    // terminate directly rather than unwinding `main()` while a worker still references `ctx`.
    const drain_deadline_ms = stdx.time.nowMonotonicMs(ctx.io) + 5000;
    while (ctx.active_rpcs.load(.acquire) > 0) {
        if (ctx.shutdown_requested.load(.acquire) and stdx.time.nowMonotonicMs(ctx.io) >= drain_deadline_ms) {
            logErr(ctx.io, "beacond: shutdown drain timed out with {d} active worker(s); exiting", .{
                ctx.active_rpcs.load(.acquire),
            });
            std.process.exit(0);
        }
        stdx.time.sleepMs(ctx.io, 5);
    }
}

fn workerEntry(ctx: *ServerContext, stream: std.Io.net.Stream) void {
    defer _ = ctx.active_rpcs.fetchSub(1, .acq_rel);
    var stream_closed = false;
    defer if (!stream_closed) stream.close(ctx.io);

    stdx.net.setSocketTimeouts(stream.socket.handle, ctx.request_read_timeout_ms);

    var rpc_arena_impl: std.heap.ArenaAllocator = .init(ctx.gpa);
    defer rpc_arena_impl.deinit();
    const arena = rpc_arena_impl.allocator();

    const should_exit = handleRpc(ctx, arena, stream);
    if (should_exit) {
        // Signal serveLoop and active streaming workers immediately so no new RPCs are accepted during drain.
        ctx.shutdown_requested.store(true, .release);
        stream.shutdown(ctx.io, .send) catch {};
        stream.close(ctx.io);
        stream_closed = true;
        stdx.time.sleepMs(ctx.io, 150);

        if (builtin.os.tag == .windows) {
            // Windows accept() does not poll, so drain sibling workers cleanly here before exiting.
            const drain_deadline_ms = stdx.time.nowMonotonicMs(ctx.io) + 5000;
            while (ctx.active_rpcs.load(.acquire) > 1 and stdx.time.nowMonotonicMs(ctx.io) < drain_deadline_ms) {
                stdx.time.sleepMs(ctx.io, 5);
            }
            ctx.sampler.deinit();
            std.process.exit(0);
        }
    }
}

fn handleRpc(ctx: *ServerContext, arena: std.mem.Allocator, stream: std.Io.net.Stream) bool {
    const req_deadline_ms = stdx.time.nowMonotonicMs(ctx.io) + ctx.request_read_timeout_ms;
    const raw_hdr = proto.frame.readHeaderDeadline(ctx.io, stream, req_deadline_ms) catch return false;
    const hdr = proto.frame.decodeHeader(raw_hdr) catch |err| switch (err) {
        error.UnsupportedVersion => {
            const req_id = proto.frame.extractRequestId(raw_hdr);
            sendErrorFrame(ctx.io, arena, stream, req_id, "ERR_VERSION_MISMATCH", "unsupported protocol version");
            return false;
        },
        error.InvalidMagic, error.InvalidFrameType, error.FrameTooLarge => return false,
    };

    if (hdr.frame_type != .request) {
        sendErrorFrame(ctx.io, arena, stream, hdr.request_id, "ERR_BAD_FRAME", "expected request frame");
        return false;
    }

    const payload = arena.alloc(u8, hdr.payload_len) catch return false;
    if (hdr.payload_len > 0) {
        stdx.net.readExactDeadline(ctx.io, stream, payload, req_deadline_ms) catch return false;
    }

    const req = proto.rpc.decodeJsonLeaky(proto.rpc.RequestEnvelope, arena, payload) catch {
        sendErrorFrame(ctx.io, arena, stream, hdr.request_id, "ERR_BAD_JSON", "malformed request envelope");
        return false;
    };

    const now_sec = stdx.time.nowUnixSec(ctx.io);
    proto.auth.verifyRequest(
        ctx.io,
        arena,
        ctx.nonce_cache,
        req,
        ctx.cfg.node_id,
        ctx.cfg.authorized_keys,
        now_sec,
    ) catch |err| {
        const code = switch (err) {
            error.TargetNodeMismatch => "ERR_TARGET_MISMATCH",
            error.TimestampSkew => "ERR_TIMESTAMP_SKEW",
            error.ReplayDetected => "ERR_REPLAY_DETECTED",
            error.RateLimited => "ERR_RATE_LIMITED",
            else => "ERR_UNAUTHORIZED",
        };
        sendErrorFrame(ctx.io, arena, stream, hdr.request_id, code, @errorName(err));
        return false;
    };

    if (std.mem.eql(u8, req.method, "health.get")) {
        const snap = ctx.sampler.snapshot(
            arena,
            ctx.cfg.node_id,
            ctx.cfg.labels,
            ctx.cfg.capabilities,
        ) catch {
            sendErrorFrame(ctx.io, arena, stream, hdr.request_id, "ERR_INTERNAL", "failed to collect health telemetry");
            return false;
        };
        const resp_json = proto.rpc.encodeJsonAlloc(arena, snap) catch return false;
        writeResponseFrameBounded(ctx.io, stream, .response, hdr.request_id, resp_json);
    } else if (std.mem.eql(u8, req.method, "exec.run")) {
        handleExecRun(ctx, arena, stream, hdr.request_id, req.params_json);
    } else if (std.mem.eql(u8, req.method, "containers.list")) {
        handleContainersList(ctx, arena, stream, hdr.request_id, req.params_json);
    } else if (std.mem.eql(u8, req.method, "containers.action")) {
        handleContainersAction(ctx, arena, stream, hdr.request_id, req.params_json);
    } else if (std.mem.eql(u8, req.method, "containers.logs")) {
        handleContainersLogs(ctx, arena, stream, hdr.request_id, req.params_json);
    } else if (std.mem.eql(u8, req.method, "agent.update")) {
        return handleAgentUpdate(ctx, arena, stream, hdr.request_id, req.params_json);
    } else {
        sendErrorFrame(ctx.io, arena, stream, hdr.request_id, "ERR_UNKNOWN_METHOD", "method not supported");
    }
    return false;
}

fn checkContainersEligible(
    ctx: *ServerContext,
    arena: std.mem.Allocator,
    stream: std.Io.net.Stream,
    request_id: u32,
) bool {
    if (@import("builtin").os.tag != .linux) {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_UNSUPPORTED", "containers primitive is only supported on Linux");
        return false;
    }
    if (!ctx.cfg.capabilities.allow_containers) {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_FORBIDDEN", "containers capability is disabled on this node");
        return false;
    }
    return true;
}

fn sendDockerError(
    io: std.Io,
    arena: std.mem.Allocator,
    stream: std.Io.net.Stream,
    request_id: u32,
    err: anyerror,
) void {
    const code = switch (err) {
        error.ContainerNotFound => "ERR_NOT_FOUND",
        error.ContainerConflict => "ERR_CONFLICT",
        error.InvalidContainerId, error.InvalidAction, error.InvalidTimeout => "ERR_BAD_PARAMS",
        error.FileNotFound, error.AccessDenied, error.PermissionDenied, error.ConnectionRefused => "ERR_DOCKER_UNAVAILABLE",
        error.UnsupportedOs => "ERR_UNSUPPORTED",
        else => "ERR_DOCKER_ERROR",
    };
    sendErrorFrame(io, arena, stream, request_id, code, @errorName(err));
}

fn handleContainersList(
    ctx: *ServerContext,
    arena: std.mem.Allocator,
    stream: std.Io.net.Stream,
    request_id: u32,
    params_json: []const u8,
) void {
    if (!checkContainersEligible(ctx, arena, stream, request_id)) return;

    const params = proto.rpc.decodeJsonLeaky(proto.rpc.ContainersListParams, arena, params_json) catch {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_BAD_PARAMS", "malformed containers.list params");
        return;
    };

    const resp = platform.docker.listContainers(ctx.io, arena, ctx.cfg.docker_socket_path, params.all) catch |err| {
        sendDockerError(ctx.io, arena, stream, request_id, err);
        return;
    };

    const resp_json = proto.rpc.encodeJsonAlloc(arena, resp) catch return;
    writeResponseFrameBounded(ctx.io, stream, .response, request_id, resp_json);
}

fn handleContainersAction(
    ctx: *ServerContext,
    arena: std.mem.Allocator,
    stream: std.Io.net.Stream,
    request_id: u32,
    params_json: []const u8,
) void {
    if (!checkContainersEligible(ctx, arena, stream, request_id)) return;

    const params = proto.rpc.decodeJsonLeaky(proto.rpc.ContainersActionParams, arena, params_json) catch {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_BAD_PARAMS", "malformed containers.action params");
        return;
    };

    if (!platform.docker.isValidContainerIdOrName(params.id) or !platform.docker.isValidAction(params.action)) {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_BAD_PARAMS", "invalid container id or action");
        return;
    }
    if (params.timeout_sec) |t| {
        if (t > 300) {
            sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_BAD_PARAMS", "timeout_sec cannot exceed 300");
            return;
        }
    }

    const resp = platform.docker.containerAction(ctx.io, arena, ctx.cfg.docker_socket_path, params) catch |err| {
        sendDockerError(ctx.io, arena, stream, request_id, err);
        return;
    };

    const resp_json = proto.rpc.encodeJsonAlloc(arena, resp) catch return;
    writeResponseFrameBounded(ctx.io, stream, .response, request_id, resp_json);
}

fn handleContainersLogs(
    ctx: *ServerContext,
    arena: std.mem.Allocator,
    stream: std.Io.net.Stream,
    request_id: u32,
    params_json: []const u8,
) void {
    if (!checkContainersEligible(ctx, arena, stream, request_id)) return;

    const params = proto.rpc.decodeJsonLeaky(proto.rpc.ContainersLogsParams, arena, params_json) catch {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_BAD_PARAMS", "malformed containers.logs params");
        return;
    };

    if (!platform.docker.isValidContainerIdOrName(params.id)) {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_BAD_PARAMS", "invalid container id");
        return;
    }
    if (params.tail) |t| {
        if (t > 100_000) {
            sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_BAD_PARAMS", "tail cannot exceed 100000");
            return;
        }
    }

    stdx.net.setSendTimeout(stream.socket.handle, 10_000);
    stdx.net.setRecvTimeout(stream.socket.handle, 0);

    var sink = proto.frame.FrameSink.init(ctx.io, stream, request_id);
    const end_info = platform.docker.streamLogs(
        ctx.io,
        arena,
        ctx.cfg.docker_socket_path,
        params,
        &sink,
        stream.socket.handle,
        &ctx.shutdown_requested,
    ) catch |err| {
        if (!sink.write_failed.load(.acquire)) {
            sendDockerError(ctx.io, arena, stream, request_id, err);
        }
        return;
    };

    if (!sink.write_failed.load(.acquire)) {
        const end_json = proto.rpc.encodeJsonAlloc(arena, end_info) catch return;
        writeResponseFrameBounded(ctx.io, stream, .stream_end, request_id, end_json);
    }
}

fn handleExecRun(
    ctx: *ServerContext,
    arena: std.mem.Allocator,
    stream: std.Io.net.Stream,
    request_id: u32,
    params_json: []const u8,
) void {
    if (!ctx.cfg.capabilities.allow_exec) {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_FORBIDDEN", "exec capability is disabled on this node");
        return;
    }

    const params = proto.rpc.decodeJsonLeaky(proto.rpc.ExecRunParams, arena, params_json) catch {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_BAD_PARAMS", "malformed exec.run params");
        return;
    };

    if (params.argv.len == 0 or params.argv.len > 256 or params.argv[0].len == 0 or params.timeout_sec > 86_400 or config.hasEmbeddedNulInExecParams(params)) {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_BAD_PARAMS", "invalid argv, cwd, or timeout_sec");
        return;
    }

    if (!config.isExecCommandAllowed(ctx.cfg, params.argv[0])) {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_FORBIDDEN", "command not in exec_allowlist");
        return;
    }
    if (!config.isExecCwdCombinationAllowed(ctx.cfg, params)) {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_FORBIDDEN", "relative command with cwd is forbidden under exec_allowlist");
        return;
    }

    stdx.net.setSendTimeout(stream.socket.handle, 10_000);
    stdx.net.setRecvTimeout(stream.socket.handle, 0);

    var sink = platform.exec.FrameSink.init(ctx.io, stream, request_id);
    const end_info = platform.exec.runStreaming(
        ctx.io,
        params,
        &sink,
        stream.socket.handle,
        &ctx.shutdown_requested,
    ) catch |err| {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_SPAWN_FAILED", @errorName(err));
        return;
    };

    if (!sink.write_failed.load(.acquire)) {
        const end_json = proto.rpc.encodeJsonAlloc(arena, end_info) catch return;
        writeResponseFrameBounded(ctx.io, stream, .stream_end, request_id, end_json);
    }
}

fn handleAgentUpdate(
    ctx: *ServerContext,
    arena: std.mem.Allocator,
    stream: std.Io.net.Stream,
    request_id: u32,
    params_json: []const u8,
) bool {
    if (!ctx.cfg.capabilities.allow_update) {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_FORBIDDEN", "agent.update capability is disabled on this node");
        return false;
    }

    const params = proto.rpc.decodeJsonLeaky(proto.rpc.AgentUpdateParams, arena, params_json) catch {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_BAD_PARAMS", "malformed agent.update params");
        return false;
    };

    updater.validateHttpUrl(params.manifest_url) catch {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_BAD_PARAMS", "invalid manifest_url (must be http:// or https://)");
        return false;
    };
    if (params.sig_url) |su| {
        updater.validateHttpUrl(su) catch {
            sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_BAD_PARAMS", "invalid sig_url (must be http:// or https://)");
            return false;
        };
    }

    _ = updater.compiledReleasePublicKey() catch {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_UPDATE_UNCONFIGURED", "no release public key compiled into this binary");
        return false;
    };

    if (ctx.update_in_progress.swap(true, .acq_rel)) {
        sendErrorFrame(ctx.io, arena, stream, request_id, "ERR_UPDATE_IN_PROGRESS", "an update is already in progress");
        return false;
    }
    var succeeded = false;
    defer if (!succeeded) ctx.update_in_progress.store(false, .release);

    stdx.net.setSendTimeout(stream.socket.handle, 10_000);
    stdx.net.setRecvTimeout(stream.socket.handle, 0);

    const res = updater.performSelfUpdate(
        ctx.io,
        ctx.gpa,
        arena,
        params,
        stream,
        &ctx.shutdown_requested,
    ) catch |err| {
        const code = switch (err) {
            error.UpdateUnconfigured => "ERR_UPDATE_UNCONFIGURED",
            error.InvalidManifestSignature => "ERR_INVALID_SIGNATURE",
            error.AlreadyUpToDate => "ERR_ALREADY_UP_TO_DATE",
            error.VersionDowngrade => "ERR_VERSION_DOWNGRADE",
            error.TargetNotFound => "ERR_TARGET_NOT_FOUND",
            error.Sha256Mismatch, error.SizeMismatch, error.EmptyBinary => "ERR_CHECKSUM_MISMATCH",
            error.UnsupportedUriScheme, error.InvalidUrl => "ERR_BAD_PARAMS",
            error.InvalidManifest, error.InvalidVersion => "ERR_BAD_MANIFEST",
            error.PayloadTooLarge => "ERR_PAYLOAD_TOO_LARGE",
            error.HttpTimeout => "ERR_UPDATE_TIMEOUT",
            error.UpdateCanceled => "ERR_UPDATE_CANCELED",
            else => "ERR_UPDATE_FAILED",
        };
        sendErrorFrame(ctx.io, arena, stream, request_id, code, @errorName(err));
        return false;
    };

    succeeded = true;
    const restarting = !ctx.no_exit_on_update;
    if (proto.rpc.encodeJsonAlloc(arena, proto.rpc.AgentUpdateResponse{
        .ok = true,
        .old_version = res.old_version,
        .new_version = res.new_version,
        .target = res.target,
        .restarting = restarting,
    })) |resp_json| {
        writeResponseFrameBounded(ctx.io, stream, .response, request_id, resp_json);
    } else |_| {}
    logErr(ctx.io, "beacond: updated {s} -> {s} ({s}); restarting={any}", .{
        res.old_version,
        res.new_version,
        res.target,
        restarting,
    });
    return restarting;
}

fn writeResponseFrameBounded(
    io: std.Io,
    stream: std.Io.net.Stream,
    frame_type: proto.frame.FrameType,
    request_id: u32,
    payload: []const u8,
) void {
    const deadline_ms = stdx.time.nowMonotonicMs(io) + response_write_timeout_ms;
    proto.frame.writeFrameDeadline(io, stream, frame_type, request_id, payload, deadline_ms) catch {};
}

fn sendErrorFrame(
    io: std.Io,
    allocator: std.mem.Allocator,
    stream: std.Io.net.Stream,
    request_id: u32,
    code: []const u8,
    message: []const u8,
) void {
    const deadline_ms = stdx.time.nowMonotonicMs(io) + response_write_timeout_ms;
    sendErrorFrameDeadline(io, allocator, stream, request_id, code, message, deadline_ms);
}

fn sendErrorFrameDeadline(
    io: std.Io,
    allocator: std.mem.Allocator,
    stream: std.Io.net.Stream,
    request_id: u32,
    code: []const u8,
    message: []const u8,
    deadline_ms: u64,
) void {
    const err_json = proto.rpc.encodeJsonAlloc(allocator, proto.rpc.ErrorPayload{
        .code = code,
        .message = message,
    }) catch return;
    defer allocator.free(err_json);
    proto.frame.writeFrameDeadline(io, stream, .err, request_id, err_json, deadline_ms) catch {};
}

fn logErr(io: std.Io, comptime fmt: []const u8, args: anytype) void {
    var buf: [512]u8 = undefined;
    var w = std.Io.File.stderr().writer(io, &buf);
    w.interface.print(fmt ++ "\n", args) catch return;
    w.interface.flush() catch {};
}

fn fatal(io: std.Io, comptime fmt: []const u8, args: anytype) noreturn {
    logErr(io, "beacond: error: " ++ fmt, args);
    std.process.exit(1);
}

fn appendLabelsArg(
    io: std.Io,
    arena: std.mem.Allocator,
    list: *std.ArrayList([]const u8),
    raw: []const u8,
) !void {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) fatal(io, "empty --label value", .{});
    var parts = std.mem.splitScalar(u8, trimmed, ',');
    while (parts.next()) |raw_part| {
        const part = std.mem.trim(u8, raw_part, " \t");
        if (part.len == 0) fatal(io, "invalid --label '{s}'", .{raw});
        try list.append(arena, part);
    }
}

fn runInit(
    io: std.Io,
    arena: std.mem.Allocator,
    environ_map: *const std.process.Environ.Map,
    args: []const []const u8,
) !void {
    var out_path_opt: ?[]const u8 = null;
    var node_id_opt: ?[]const u8 = null;
    var listen_opt: ?[]const u8 = null;
    var allow_any_listen = false;
    var allow_exec = false;
    var allow_containers = false;
    var no_update = false;
    var docker_socket_opt: ?[]const u8 = null;
    var force = false;
    var keys: std.ArrayList([]const u8) = .empty;
    var labels: std.ArrayList([]const u8) = .empty;
    var exec_allow: std.ArrayList([]const u8) = .empty;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--out") or std.mem.eql(u8, arg, "-o")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after {s}", .{arg});
            out_path_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--key") or std.mem.eql(u8, arg, "-k")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing key or .pub path after {s}", .{arg});
            try keys.append(arena, args[i]);
        } else if (std.mem.eql(u8, arg, "--node-id") or std.mem.eql(u8, arg, "-n")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing node ID after {s}", .{arg});
            node_id_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--listen") or std.mem.eql(u8, arg, "-L")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing address after {s}", .{arg});
            listen_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--allow-any-listen")) {
            allow_any_listen = true;
        } else if (std.mem.eql(u8, arg, "--label") or std.mem.eql(u8, arg, "-l")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing k=v label after {s}", .{arg});
            try appendLabelsArg(io, arena, &labels, args[i]);
        } else if (std.mem.eql(u8, arg, "--allow-exec")) {
            allow_exec = true;
        } else if (std.mem.eql(u8, arg, "--exec-allow")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing executable path after --exec-allow", .{});
            try exec_allow.append(arena, args[i]);
        } else if (std.mem.eql(u8, arg, "--allow-containers")) {
            allow_containers = true;
        } else if (std.mem.eql(u8, arg, "--docker-socket")) {
            i += 1;
            if (i >= args.len) fatal(io, "missing path after --docker-socket", .{});
            docker_socket_opt = args[i];
        } else if (std.mem.eql(u8, arg, "--no-update")) {
            no_update = true;
        } else if (std.mem.eql(u8, arg, "--force") or std.mem.eql(u8, arg, "-f")) {
            force = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            try printInitUsage(io);
            return;
        } else {
            fatal(io, "unknown init option: {s}", .{arg});
        }
    }

    const default_cfg_dir: ?[]const u8 = stdx.fs.defaultConfigDirAlloc(arena, environ_map) catch null;
    const default_out_path: ?[]const u8 = if (default_cfg_dir) |dir|
        try std.fs.path.join(arena, &.{ dir, "beacond.zon" })
    else
        null;

    const out_path = if (out_path_opt) |raw_out|
        try stdx.fs.expandHomeAlloc(arena, environ_map, raw_out)
    else
        default_out_path orelse fatal(io, "cannot resolve default config directory (pass -o <path>)", .{});

    var auto_key_path: ?[]const u8 = null;
    if (keys.items.len == 0) {
        if (default_cfg_dir) |dir| {
            const candidate_pub = try std.fs.path.join(arena, &.{ dir, "controller.pub" });
            if (stdx.fs.fileExists(io, candidate_pub)) {
                try keys.append(arena, candidate_pub);
                auto_key_path = candidate_pub;
            }
        }
        if (keys.items.len == 0) {
            fatal(io, "missing controller public key: pass -k <pubkey_hex|path.pub> (or run `tower keygen` first)", .{});
        }
    }

    const resolved_hex_keys = try arena.alloc([]const u8, keys.items.len);
    for (keys.items, 0..) |spec, idx| {
        const ak = config.resolveKeySpec(io, arena, environ_map, spec) catch |err| {
            fatal(io, "invalid controller key '{s}': {s}", .{ spec, @errorName(err) });
        };
        const hex_buf = try arena.alloc(u8, 64);
        _ = stdx.hex.encodeLower(&ak.public_key.toBytes(), hex_buf);
        resolved_hex_keys[idx] = hex_buf;
    }

    const file_cfg: config.BeacondFileConfig = .{
        .node_id = node_id_opt,
        .listen = listen_opt orelse config.default_listen,
        .allow_any_listen = allow_any_listen,
        .labels = labels.items,
        .allow_exec = allow_exec,
        .allow_containers = allow_containers,
        .allow_update = !no_update,
        .exec_allowlist = exec_allow.items,
        .docker_socket = docker_socket_opt orelse config.default_docker_socket,
        .keys = resolved_hex_keys,
    };

    const validated = config.buildAndValidate(io, arena, environ_map, file_cfg, .{}) catch |err| {
        fatal(io, "invalid configuration: {s}", .{@errorName(err)});
    };

    const zon_bytes = try config.formatConfigZonAlloc(arena, file_cfg);
    stdx.fs.writeFilePublic(io, out_path, zon_bytes, force) catch |err| {
        fatal(io, "failed to write '{s}': {s} (use --force to overwrite)", .{ out_path, @errorName(err) });
    };

    const is_default_location = std.mem.eql(u8, out_path, "beacond.zon") or
        std.mem.eql(u8, out_path, "./beacond.zon") or
        (default_out_path != null and std.mem.eql(u8, out_path, default_out_path.?));

    var buf: [1024]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &buf);
    try w.interface.print("Wrote {s}\n", .{out_path});
    if (auto_key_path) |akp| {
        try w.interface.print("  key:    {s} ({s}...)\n", .{ akp, resolved_hex_keys[0][0..16] });
    } else {
        try w.interface.print("  keys:   {d} authorized controller(s)\n", .{resolved_hex_keys.len});
    }
    if (node_id_opt == null) {
        try w.interface.print("  node:   {s} (from hostname)\n", .{validated.node_id});
    } else {
        try w.interface.print("  node:   {s}\n", .{validated.node_id});
    }
    try w.interface.print("  listen: {s}:{d}\n", .{ validated.listen_host, validated.listen_port });
    if (is_default_location) {
        try w.interface.writeAll("\nStart with:\n  beacond\n");
    } else {
        try w.interface.print("\nStart with:\n  beacond -c {s}\n", .{out_path});
    }
    try w.interface.flush();
}

fn printInitUsage(io: std.Io) !void {
    var buf: [1024]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &buf);
    try w.interface.writeAll(
        \\Usage: beacond init [options]
        \\
        \\Creates a minimal beacond.zon config file (default: ~/.config/beacon/beacond.zon).
        \\If -k is omitted, uses ~/.config/beacon/controller.pub when present.
        \\
        \\Options:
        \\  -o, --out <path>          Output config path
        \\  -k, --key <hex|path>      Authorized controller pubkey hex or .pub path (repeatable)
        \\  -n, --node-id <id>        Explicit node ID (defaults to local hostname at runtime)
        \\  -L, --listen <host[:port]> Listen address (default: 127.0.0.1:9470)
        \\      --allow-any-listen    Allow binding 0.0.0.0 / :: wildcard addresses
        \\  -l, --label <k=v,...>     Node label(s) (repeatable)
        \\      --allow-exec          Enable exec.run RPCs
        \\      --exec-allow <cmd>    Restrict exec.run to exact argv[0] (repeatable)
        \\      --allow-containers    Enable Linux Docker container RPCs
        \\      --docker-socket <p>   Docker Engine Unix socket path
        \\      --no-update           Disable agent.update RPCs
        \\  -f, --force               Overwrite existing config file
        \\  -h, --help                Show this help
        \\
    );
    try w.interface.flush();
}

fn printUsage(io: std.Io) !void {
    var buf: [1024]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &buf);
    try w.interface.writeAll(
        \\Usage: beacond [options]
        \\       beacond init [options]
        \\
        \\Runs with no config file when -k is given, or loads ./beacond.zon or
        \\~/.config/beacon/beacond.zon automatically. CLI flags override config values.
        \\
        \\Options:
        \\  -c, --config <path>        Path to beacond.zon
        \\  -k, --key <hex|path>       Authorized controller pubkey hex or .pub path (repeatable)
        \\  -n, --node-id <id>         Node ID (default: local hostname)
        \\  -L, --listen <host[:port]> Listen address (default: 127.0.0.1:9470)
        \\      --allow-any-listen     Allow binding 0.0.0.0 / :: wildcard addresses
        \\  -l, --label <k=v,...>      Node label(s) (repeatable)
        \\      --allow-exec           Enable exec.run RPCs
        \\      --exec-allow <cmd>     Restrict exec.run to exact argv[0] (repeatable)
        \\      --allow-containers     Enable Linux Docker container RPCs
        \\      --docker-socket <path> Docker Engine Unix socket path
        \\      --no-update            Disable agent.update RPCs
        \\      --max-requests <N>     Exit cleanly after handling N connections
        \\      --no-exit-on-update    Swap binary on agent.update without exiting process
        \\  -v, --version              Print version and exit
        \\  -h, --help                 Show this help
        \\
    );
    try w.interface.flush();
}

fn makeUnixStreamPair() ![2]std.Io.net.Stream {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    var fds: [2]std.posix.socket_t = undefined;
    if (std.posix.errno(std.posix.system.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds)) != .SUCCESS) {
        return error.SkipZigTest;
    }
    for (fds) |fd| {
        _ = std.posix.system.fcntl(fd, std.posix.F.SETFD, @as(usize, std.posix.FD_CLOEXEC));
    }
    return .{
        .{ .socket = .{ .handle = fds[0], .address = .{ .ip4 = .loopback(0) } } },
        .{ .socket = .{ .handle = fds[1], .address = .{ .ip4 = .loopback(0) } } },
    };
}

test "beacond RPC handler serves health.get and rejects invalid frames and replays" {
    const gpa = std.testing.allocator;
    var arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    const kp = proto.auth.Ed25519.KeyPair.generate(io);
    var pub_hex: [64]u8 = undefined;
    _ = stdx.hex.encodeLower(&kp.public_key.toBytes(), &pub_hex);

    const cfg_valid_zon = try std.fmt.allocPrintSentinel(
        arena,
        \\.{{
        \\    .node_id = "loopback-node",
        \\    .labels = .{{ "role=test" }},
        \\    .keys = .{{ "{s}" }},
        \\}}
    ,
        .{pub_hex},
        0,
    );
    const validated = try config.parseAndValidate(io, gpa, arena, cfg_valid_zon, "test.zon");

    var sampler = platform.HealthSampler.init(io);
    try sampler.start();
    defer sampler.deinit();

    var nonce_cache = proto.auth.NonceCache.init();
    var ctx: ServerContext = .{
        .io = io,
        .gpa = gpa,
        .cfg = validated,
        .sampler = &sampler,
        .nonce_cache = &nonce_cache,
    };

    // 1. Non-Beacon HTTP garbage is dropped cleanly.
    {
        const pair = try makeUnixStreamPair();
        const server_stream = pair[0];
        const client_stream = pair[1];
        defer client_stream.close(io);

        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, server_stream });
        try stdx.net.writeAll(io, client_stream, "GET / HTTP/1.1\r\n\r\n");
        t.join();
    }

    // 2. Unsupported protocol version 0x99 returns ERR_VERSION_MISMATCH.
    {
        const pair = try makeUnixStreamPair();
        const server_stream = pair[0];
        const client_stream = pair[1];
        defer client_stream.close(io);

        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, server_stream });
        const bad_hdr: proto.frame.FrameHeader = .{
            .version = 0x99,
            .frame_type = .request,
            .request_id = 17,
            .payload_len = 2,
        };
        const raw = bad_hdr.encode();
        try stdx.net.writeAll(io, client_stream, &raw);
        try stdx.net.writeAll(io, client_stream, "{}");

        const resp = try proto.frame.readFrameAlloc(io, client_stream, arena);
        try std.testing.expectEqual(proto.frame.FrameType.err, resp.header.frame_type);
        try std.testing.expectEqual(@as(u32, 17), resp.header.request_id);
        const err_payload = try proto.rpc.decodeJsonLeaky(proto.rpc.ErrorPayload, arena, resp.payload);
        try std.testing.expectEqualStrings("ERR_VERSION_MISMATCH", err_payload.code);
        t.join();
    }

    // 3. Valid signed health.get returns HealthResponse, and 4. exact replay returns ERR_REPLAY_DETECTED.
    const req = try proto.auth.signRequestAlloc(io, arena, kp, "loopback-node", "health.get", "{}");
    const req_json = try proto.rpc.encodeJsonAlloc(arena, req);

    {
        const pair = try makeUnixStreamPair();
        const server_stream = pair[0];
        const client_stream = pair[1];
        defer client_stream.close(io);

        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, server_stream });
        try proto.frame.writeFrame(io, client_stream, .request, 1, req_json);

        const resp = try proto.frame.readFrameAlloc(io, client_stream, arena);
        try std.testing.expectEqual(proto.frame.FrameType.response, resp.header.frame_type);
        const health = try proto.rpc.decodeJsonLeaky(proto.rpc.HealthResponse, arena, resp.payload);
        try std.testing.expectEqualStrings("loopback-node", health.node_id);
        try std.testing.expect(health.mem_total_bytes > 0);
        t.join();
    }

    {
        const pair = try makeUnixStreamPair();
        const server_stream = pair[0];
        const client_stream = pair[1];
        defer client_stream.close(io);

        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, server_stream });
        try proto.frame.writeFrame(io, client_stream, .request, 2, req_json);

        const resp = try proto.frame.readFrameAlloc(io, client_stream, arena);
        try std.testing.expectEqual(proto.frame.FrameType.err, resp.header.frame_type);
        const err_payload = try proto.rpc.decodeJsonLeaky(proto.rpc.ErrorPayload, arena, resp.payload);
        try std.testing.expectEqualStrings("ERR_REPLAY_DETECTED", err_payload.code);
        t.join();
    }

    // 5. allow_exec = false rejects exec.run with ERR_FORBIDDEN.
    {
        const pair = try makeUnixStreamPair();
        const server_stream = pair[0];
        const client_stream = pair[1];
        defer client_stream.close(io);

        const exec_params = try proto.rpc.encodeJsonAlloc(arena, proto.rpc.ExecRunParams{
            .argv = &.{"/bin/echo", "hi"},
        });
        const exec_req = try proto.auth.signRequestAlloc(io, arena, kp, "loopback-node", "exec.run", exec_params);
        const exec_req_json = try proto.rpc.encodeJsonAlloc(arena, exec_req);

        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, server_stream });
        try proto.frame.writeFrame(io, client_stream, .request, 3, exec_req_json);

        const resp = try proto.frame.readFrameAlloc(io, client_stream, arena);
        try std.testing.expectEqual(proto.frame.FrameType.err, resp.header.frame_type);
        const err_payload = try proto.rpc.decodeJsonLeaky(proto.rpc.ErrorPayload, arena, resp.payload);
        try std.testing.expectEqualStrings("ERR_FORBIDDEN", err_payload.code);
        t.join();
    }
}

test "beacond exec.run enforces allowlist, streams output, and cancels on disconnect" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    var arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    const kp = proto.auth.Ed25519.KeyPair.generate(io);
    var pub_hex: [64]u8 = undefined;
    _ = stdx.hex.encodeLower(&kp.public_key.toBytes(), &pub_hex);

    const cfg_zon = try std.fmt.allocPrintSentinel(
        arena,
        \\.{{
        \\    .node_id = "exec-node",
        \\    .allow_exec = true,
        \\    .exec_allowlist = .{{ "/bin/echo", "/bin/sh" }},
        \\    .keys = .{{ "{s}" }},
        \\}}
    ,
        .{pub_hex},
        0,
    );
    const validated = try config.parseAndValidate(io, gpa, arena, cfg_zon, "exec.zon");

    var sampler = platform.HealthSampler.init(io);
    defer sampler.deinit();
    var nonce_cache = proto.auth.NonceCache.init();
    var ctx: ServerContext = .{
        .io = io,
        .gpa = gpa,
        .cfg = validated,
        .sampler = &sampler,
        .nonce_cache = &nonce_cache,
    };

    // 1. Disallowed command is rejected with ERR_FORBIDDEN.
    {
        const pair = try makeUnixStreamPair();
        const server_stream = pair[0];
        const client_stream = pair[1];
        defer client_stream.close(io);

        const params_json = try proto.rpc.encodeJsonAlloc(arena, proto.rpc.ExecRunParams{
            .argv = &.{"/usr/bin/env"},
        });
        const req = try proto.auth.signRequestAlloc(io, arena, kp, "exec-node", "exec.run", params_json);
        const req_json = try proto.rpc.encodeJsonAlloc(arena, req);

        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, server_stream });
        try proto.frame.writeFrame(io, client_stream, .request, 10, req_json);

        const resp = try proto.frame.readFrameAlloc(io, client_stream, arena);
        try std.testing.expectEqual(proto.frame.FrameType.err, resp.header.frame_type);
        const err_payload = try proto.rpc.decodeJsonLeaky(proto.rpc.ErrorPayload, arena, resp.payload);
        try std.testing.expectEqualStrings("ERR_FORBIDDEN", err_payload.code);
        t.join();
    }

    // 2. Allowed /bin/echo streams stdout + StreamEnd(exit_code=0).
    {
        const pair = try makeUnixStreamPair();
        const server_stream = pair[0];
        const client_stream = pair[1];
        defer client_stream.close(io);

        const params_json = try proto.rpc.encodeJsonAlloc(arena, proto.rpc.ExecRunParams{
            .argv = &.{ "/bin/echo", "hello-exec" },
        });
        const req = try proto.auth.signRequestAlloc(io, arena, kp, "exec-node", "exec.run", params_json);
        const req_json = try proto.rpc.encodeJsonAlloc(arena, req);

        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, server_stream });
        try proto.frame.writeFrame(io, client_stream, .request, 11, req_json);

        var out_buf: std.ArrayList(u8) = .empty;
        var end_info: ?proto.rpc.ExecStreamEnd = null;
        while (true) {
            const f = try proto.frame.readFrameAlloc(io, client_stream, arena);
            if (f.header.frame_type == .stream_chunk) {
                const chunk = try proto.rpc.decodeStreamChunk(f.payload);
                if (chunk.stream == .stdout) try out_buf.appendSlice(arena, chunk.data);
            } else if (f.header.frame_type == .stream_end) {
                end_info = try proto.rpc.decodeJsonLeaky(proto.rpc.ExecStreamEnd, arena, f.payload);
                break;
            } else {
                return error.UnexpectedFrame;
            }
        }
        t.join();
        try std.testing.expectEqualStrings("hello-exec\n", out_buf.items);
        try std.testing.expectEqual(@as(i32, 0), end_info.?.exit_code);
    }

    // 3. Remote cancellation: closing client_stream tears down long-running child promptly.
    {
        const pair = try makeUnixStreamPair();
        const server_stream = pair[0];
        const client_stream = pair[1];

        const params_json = try proto.rpc.encodeJsonAlloc(arena, proto.rpc.ExecRunParams{
            .argv = &.{ "/bin/sh", "-c", "echo ready; /bin/sleep 30" },
        });
        const req = try proto.auth.signRequestAlloc(io, arena, kp, "exec-node", "exec.run", params_json);
        const req_json = try proto.rpc.encodeJsonAlloc(arena, req);

        const start_ms = stdx.time.nowMonotonicMs(io);
        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, server_stream });
        try proto.frame.writeFrame(io, client_stream, .request, 12, req_json);

        const first = try proto.frame.readFrameAlloc(io, client_stream, arena);
        try std.testing.expectEqual(proto.frame.FrameType.stream_chunk, first.header.frame_type);
        const chunk = try proto.rpc.decodeStreamChunk(first.payload);
        try std.testing.expectEqualStrings("ready\n", chunk.data);

        // Simulate Ctrl+C disconnect.
        client_stream.close(io);
        t.join();
        const elapsed = stdx.time.nowMonotonicMs(io) -| start_ms;
        try std.testing.expect(elapsed < 2000);
    }
}

test "beacond enforces Linux-only / allow_containers gate on containers.* RPCs" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    var arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    const kp = proto.auth.Ed25519.KeyPair.generate(io);
    var pub_hex: [64]u8 = undefined;
    _ = stdx.hex.encodeLower(&kp.public_key.toBytes(), &pub_hex);

    const cfg_zon = try std.fmt.allocPrintSentinel(
        arena,
        \\.{{
        \\    .node_id = "c-node",
        \\    .allow_containers = false,
        \\    .keys = .{{ "{s}" }},
        \\}}
    ,
        .{pub_hex},
        0,
    );
    const validated = try config.parseAndValidate(io, gpa, arena, cfg_zon, "c.zon");

    var sampler = platform.HealthSampler.init(io);
    defer sampler.deinit();
    var nonce_cache = proto.auth.NonceCache.init();
    var ctx: ServerContext = .{
        .io = io,
        .gpa = gpa,
        .cfg = validated,
        .sampler = &sampler,
        .nonce_cache = &nonce_cache,
    };

    const pair = try makeUnixStreamPair();
    const server_stream = pair[0];
    const client_stream = pair[1];
    defer client_stream.close(io);

    const req = try proto.auth.signRequestAlloc(io, arena, kp, "c-node", "containers.list", "{}");
    const req_json = try proto.rpc.encodeJsonAlloc(arena, req);

    _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
    const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, server_stream });
    try proto.frame.writeFrame(io, client_stream, .request, 20, req_json);

    const resp = try proto.frame.readFrameAlloc(io, client_stream, arena);
    try std.testing.expectEqual(proto.frame.FrameType.err, resp.header.frame_type);
    const err_payload = try proto.rpc.decodeJsonLeaky(proto.rpc.ErrorPayload, arena, resp.payload);
    const expected_code = if (@import("builtin").os.tag == .linux) "ERR_FORBIDDEN" else "ERR_UNSUPPORTED";
    try std.testing.expectEqualStrings(expected_code, err_payload.code);
    t.join();
}

test "beacond agent.update enforces allow_update, param URL checks, release key presence, and single-flight lock" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    var arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    const kp = proto.auth.Ed25519.KeyPair.generate(io);
    var pub_hex: [64]u8 = undefined;
    _ = stdx.hex.encodeLower(&kp.public_key.toBytes(), &pub_hex);

    // 1. allow_update = false returns ERR_FORBIDDEN.
    {
        const cfg_zon = try std.fmt.allocPrintSentinel(
            arena,
            \\.{{
            \\    .node_id = "u-disabled",
            \\    .allow_update = false,
            \\    .keys = .{{ "{s}" }},
            \\}}
        ,
            .{pub_hex},
            0,
        );
        const validated = try config.parseAndValidate(io, gpa, arena, cfg_zon, "u1.zon");
        var sampler = platform.HealthSampler.init(io);
        defer sampler.deinit();
        var nonce_cache = proto.auth.NonceCache.init();
        var ctx: ServerContext = .{
            .io = io,
            .gpa = gpa,
            .cfg = validated,
            .sampler = &sampler,
            .nonce_cache = &nonce_cache,
        };

        const pair = try makeUnixStreamPair();
        defer pair[1].close(io);
        const params_json = try proto.rpc.encodeJsonAlloc(arena, proto.rpc.AgentUpdateParams{
            .manifest_url = "https://releases.example.com/manifest.json",
        });
        const req = try proto.auth.signRequestAlloc(io, arena, kp, "u-disabled", "agent.update", params_json);
        const req_json = try proto.rpc.encodeJsonAlloc(arena, req);

        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, pair[0] });
        try proto.frame.writeFrame(io, pair[1], .request, 30, req_json);

        const resp = try proto.frame.readFrameAlloc(io, pair[1], arena);
        try std.testing.expectEqual(proto.frame.FrameType.err, resp.header.frame_type);
        const err_payload = try proto.rpc.decodeJsonLeaky(proto.rpc.ErrorPayload, arena, resp.payload);
        try std.testing.expectEqualStrings("ERR_FORBIDDEN", err_payload.code);
        t.join();
    }

    // Enabled config for remaining gate checks.
    const cfg_enabled_zon = try std.fmt.allocPrintSentinel(
        arena,
        \\.{{
        \\    .node_id = "u-node",
        \\    .allow_update = true,
        \\    .keys = .{{ "{s}" }},
        \\}}
    ,
        .{pub_hex},
        0,
    );
    const validated_enabled = try config.parseAndValidate(io, gpa, arena, cfg_enabled_zon, "u2.zon");
    var sampler = platform.HealthSampler.init(io);
    defer sampler.deinit();
    var nonce_cache = proto.auth.NonceCache.init();
    var ctx: ServerContext = .{
        .io = io,
        .gpa = gpa,
        .cfg = validated_enabled,
        .sampler = &sampler,
        .nonce_cache = &nonce_cache,
    };

    // 2. Invalid file:// manifest_url returns ERR_BAD_PARAMS.
    {
        const pair = try makeUnixStreamPair();
        defer pair[1].close(io);
        const params_json = try proto.rpc.encodeJsonAlloc(arena, proto.rpc.AgentUpdateParams{
            .manifest_url = "file:///etc/passwd",
        });
        const req = try proto.auth.signRequestAlloc(io, arena, kp, "u-node", "agent.update", params_json);
        const req_json = try proto.rpc.encodeJsonAlloc(arena, req);

        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, pair[0] });
        try proto.frame.writeFrame(io, pair[1], .request, 31, req_json);

        const resp = try proto.frame.readFrameAlloc(io, pair[1], arena);
        try std.testing.expectEqual(proto.frame.FrameType.err, resp.header.frame_type);
        const err_payload = try proto.rpc.decodeJsonLeaky(proto.rpc.ErrorPayload, arena, resp.payload);
        try std.testing.expectEqualStrings("ERR_BAD_PARAMS", err_payload.code);
        t.join();
    }

    // 3. Default dev build (empty release_pubkey) returns ERR_UPDATE_UNCONFIGURED.
    const has_compiled_key = blk: {
        _ = updater.compiledReleasePublicKey() catch break :blk false;
        break :blk true;
    };
    if (!has_compiled_key) {
        const pair = try makeUnixStreamPair();
        defer pair[1].close(io);
        const params_json = try proto.rpc.encodeJsonAlloc(arena, proto.rpc.AgentUpdateParams{
            .manifest_url = "https://releases.example.com/manifest.json",
        });
        const req = try proto.auth.signRequestAlloc(io, arena, kp, "u-node", "agent.update", params_json);
        const req_json = try proto.rpc.encodeJsonAlloc(arena, req);

        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, pair[0] });
        try proto.frame.writeFrame(io, pair[1], .request, 32, req_json);

        const resp = try proto.frame.readFrameAlloc(io, pair[1], arena);
        try std.testing.expectEqual(proto.frame.FrameType.err, resp.header.frame_type);
        const err_payload = try proto.rpc.decodeJsonLeaky(proto.rpc.ErrorPayload, arena, resp.payload);
        try std.testing.expectEqualStrings("ERR_UPDATE_UNCONFIGURED", err_payload.code);
        t.join();
    } else {
        // 4. Concurrent update_in_progress returns ERR_UPDATE_IN_PROGRESS when compiled with a release key.
        ctx.update_in_progress.store(true, .release);
        defer ctx.update_in_progress.store(false, .release);

        const pair = try makeUnixStreamPair();
        defer pair[1].close(io);
        const params_json = try proto.rpc.encodeJsonAlloc(arena, proto.rpc.AgentUpdateParams{
            .manifest_url = "https://releases.example.com/manifest.json",
        });
        const req = try proto.auth.signRequestAlloc(io, arena, kp, "u-node", "agent.update", params_json);
        const req_json = try proto.rpc.encodeJsonAlloc(arena, req);

        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, pair[0] });
        try proto.frame.writeFrame(io, pair[1], .request, 33, req_json);

        const resp = try proto.frame.readFrameAlloc(io, pair[1], arena);
        try std.testing.expectEqual(proto.frame.FrameType.err, resp.header.frame_type);
        const err_payload = try proto.rpc.decodeJsonLeaky(proto.rpc.ErrorPayload, arena, resp.payload);
        try std.testing.expectEqualStrings("ERR_UPDATE_IN_PROGRESS", err_payload.code);
        t.join();
    }
}

test "beacond handles idle timeout, extreme minInt(i64) timestamp, and NUL/cwd exec checks without crashing" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    var arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    const kp = proto.auth.Ed25519.KeyPair.generate(io);
    var pub_hex: [64]u8 = undefined;
    _ = stdx.hex.encodeLower(&kp.public_key.toBytes(), &pub_hex);

    const cfg_zon = try std.fmt.allocPrintSentinel(
        arena,
        \\.{{
        \\    .node_id = "hardened-node",
        \\    .allow_exec = true,
        \\    .exec_allowlist = .{{ "/bin/echo", "echo" }},
        \\    .keys = .{{ "{s}" }},
        \\}}
    ,
        .{pub_hex},
        0,
    );
    const validated = try config.parseAndValidate(io, gpa, arena, cfg_zon, "hardened.zon");

    var sampler = platform.HealthSampler.init(io);
    defer sampler.deinit();
    var nonce_cache = proto.auth.NonceCache.init();
    var ctx: ServerContext = .{
        .io = io,
        .gpa = gpa,
        .cfg = validated,
        .sampler = &sampler,
        .nonce_cache = &nonce_cache,
        .request_read_timeout_ms = 60,
    };

    // 1. Idle unauthenticated peer expires cleanly without panicking in Debug mode.
    {
        const pair = try makeUnixStreamPair();
        defer pair[1].close(io);
        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, pair[0] });
        t.join();
        try std.testing.expectEqual(@as(usize, 0), ctx.active_rpcs.load(.acquire));
    }

    // 2. Unauthenticated extreme negative timestamp returns ERR_TIMESTAMP_SKEW (no i64 overflow).
    ctx.request_read_timeout_ms = 5000;
    {
        const pair = try makeUnixStreamPair();
        defer pair[1].close(io);

        const dummy_sig: [128]u8 = @splat('0');
        const bad_ts_req: proto.rpc.RequestEnvelope = .{
            .id = "00000000000000000000000000000001",
            .target_node_id = "hardened-node",
            .ts = std.math.minInt(i64),
            .nonce = "00000000000000000000000000000001",
            .key_id = pub_hex[0..16],
            .method = "health.get",
            .params_json = "{}",
            .sig = &dummy_sig,
        };
        const req_json = try proto.rpc.encodeJsonAlloc(arena, bad_ts_req);

        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, pair[0] });
        try proto.frame.writeFrame(io, pair[1], .request, 40, req_json);

        const resp = try proto.frame.readFrameAlloc(io, pair[1], arena);
        try std.testing.expectEqual(proto.frame.FrameType.err, resp.header.frame_type);
        const err_payload = try proto.rpc.decodeJsonLeaky(proto.rpc.ErrorPayload, arena, resp.payload);
        try std.testing.expectEqualStrings("ERR_TIMESTAMP_SKEW", err_payload.code);
        t.join();
    }

    // 3. Embedded NUL byte in exec.run argv is rejected with ERR_BAD_PARAMS.
    {
        const pair = try makeUnixStreamPair();
        defer pair[1].close(io);

        const params_json = try proto.rpc.encodeJsonAlloc(arena, proto.rpc.ExecRunParams{
            .argv = &.{ "/bin/echo", "bad\x00arg" },
        });
        const req = try proto.auth.signRequestAlloc(io, arena, kp, "hardened-node", "exec.run", params_json);
        const req_json = try proto.rpc.encodeJsonAlloc(arena, req);

        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, pair[0] });
        try proto.frame.writeFrame(io, pair[1], .request, 41, req_json);

        const resp = try proto.frame.readFrameAlloc(io, pair[1], arena);
        try std.testing.expectEqual(proto.frame.FrameType.err, resp.header.frame_type);
        const err_payload = try proto.rpc.decodeJsonLeaky(proto.rpc.ErrorPayload, arena, resp.payload);
        try std.testing.expectEqualStrings("ERR_BAD_PARAMS", err_payload.code);
        t.join();
    }

    // 4. Relative argv[0] + cwd under non-empty exec_allowlist is rejected with ERR_FORBIDDEN.
    {
        const pair = try makeUnixStreamPair();
        defer pair[1].close(io);

        const params_json = try proto.rpc.encodeJsonAlloc(arena, proto.rpc.ExecRunParams{
            .argv = &.{ "echo", "hi" },
            .cwd = "/tmp",
        });
        const req = try proto.auth.signRequestAlloc(io, arena, kp, "hardened-node", "exec.run", params_json);
        const req_json = try proto.rpc.encodeJsonAlloc(arena, req);

        _ = ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &ctx, pair[0] });
        try proto.frame.writeFrame(io, pair[1], .request, 42, req_json);

        const resp = try proto.frame.readFrameAlloc(io, pair[1], arena);
        try std.testing.expectEqual(proto.frame.FrameType.err, resp.header.frame_type);
        const err_payload = try proto.rpc.decodeJsonLeaky(proto.rpc.ErrorPayload, arena, resp.payload);
        try std.testing.expectEqualStrings("ERR_FORBIDDEN", err_payload.code);
        t.join();
    }

    // 5. Daemon shutdown_requested cancels an in-flight exec.run worker cleanly without leaving active_rpcs.
    {
        const pair = try makeUnixStreamPair();
        defer pair[1].close(io);

        const sh_cfg_zon = try std.fmt.allocPrintSentinel(
            arena,
            \\.{{
            \\    .node_id = "shutdown-node",
            \\    .allow_exec = true,
            \\    .exec_allowlist = .{{ "/bin/sh" }},
            \\    .keys = .{{ "{s}" }},
            \\}}
        ,
            .{pub_hex},
            0,
        );
        const sh_validated = try config.parseAndValidate(io, gpa, arena, sh_cfg_zon, "shutdown.zon");
        var sh_ctx: ServerContext = .{
            .io = io,
            .gpa = gpa,
            .cfg = sh_validated,
            .sampler = &sampler,
            .nonce_cache = &nonce_cache,
        };

        const params_json = try proto.rpc.encodeJsonAlloc(arena, proto.rpc.ExecRunParams{
            .argv = &.{ "/bin/sh", "-c", "echo ready; /bin/sleep 30" },
        });
        const req = try proto.auth.signRequestAlloc(io, arena, kp, "shutdown-node", "exec.run", params_json);
        const req_json = try proto.rpc.encodeJsonAlloc(arena, req);

        const start_ms = stdx.time.nowMonotonicMs(io);
        _ = sh_ctx.active_rpcs.fetchAdd(1, .acq_rel);
        const t = try std.Thread.spawn(.{}, workerEntry, .{ &sh_ctx, pair[0] });
        try proto.frame.writeFrame(io, pair[1], .request, 43, req_json);

        const first = try proto.frame.readFrameAlloc(io, pair[1], arena);
        try std.testing.expectEqual(proto.frame.FrameType.stream_chunk, first.header.frame_type);
        sh_ctx.shutdown_requested.store(true, .release);

        t.join();
        const elapsed = stdx.time.nowMonotonicMs(io) -| start_ms;
        try std.testing.expect(elapsed < 2000);
        try std.testing.expectEqual(@as(usize, 0), sh_ctx.active_rpcs.load(.acquire));
    }
}
