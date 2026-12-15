const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const stdx = @import("stdx");
const proto = @import("proto");

pub const manifest_sig_domain = "beacon-manifest-v1\n";
pub const max_url_bytes: usize = 2048;
pub const max_manifest_bytes: usize = 256 * 1024;
pub const max_sig_bytes: usize = 1024;
pub const max_binary_bytes: u64 = 64 * 1024 * 1024;
pub const metadata_http_timeout_ms: u32 = 30_000;
pub const binary_http_timeout_ms: u32 = 300_000;

pub const CanonicalTarget = struct {
    target: []const u8,
    filename: []const u8,
};

pub const canonical_targets = [_]CanonicalTarget{
    .{ .target = "aarch64-macos", .filename = "beacond-aarch64-macos" },
    .{ .target = "x86_64-windows", .filename = "beacond-x86_64-windows.exe" },
    .{ .target = "x86_64-linux-musl", .filename = "beacond-x86_64-linux-musl" },
    .{ .target = "aarch64-linux-musl", .filename = "beacond-aarch64-linux-musl" },
};

pub const ReleaseTargetEntry = struct {
    target: []const u8,
    url: []const u8,
    sha256: []const u8,
    size: ?u64 = null,
};

pub const ReleaseManifest = struct {
    version: []const u8,
    targets: []const ReleaseTargetEntry,
};

pub const PlannedUpdate = struct {
    old_version: []const u8,
    new_version: []const u8,
    target: []const u8,
    url: []const u8,
    expected_sha256: [32]u8,
    expected_size: ?u64,
};

pub const UpdateResult = struct {
    old_version: []const u8,
    new_version: []const u8,
    target: []const u8,
};

pub const FileDigest = struct {
    digest: [32]u8,
    size: u64,
};

/// Returns the canonical release target identifier for the currently compiled platform.
pub fn currentTargetName() []const u8 {
    return comptime switch (builtin.os.tag) {
        .macos => switch (builtin.cpu.arch) {
            .aarch64 => "aarch64-macos",
            else => @tagName(builtin.cpu.arch) ++ "-macos",
        },
        .windows => switch (builtin.cpu.arch) {
            .x86_64 => "x86_64-windows",
            else => @tagName(builtin.cpu.arch) ++ "-windows",
        },
        .linux => switch (builtin.cpu.arch) {
            .x86_64 => "x86_64-linux-musl",
            .aarch64 => "aarch64-linux-musl",
            else => @tagName(builtin.cpu.arch) ++ "-linux-" ++ @tagName(builtin.abi),
        },
        else => @tagName(builtin.cpu.arch) ++ "-" ++ @tagName(builtin.os.tag),
    };
}

/// Parses and validates a compiled-in Ed25519 release public key, failing closed if empty or placeholder.
pub fn parseReleasePublicKey(hex: []const u8) error{UpdateUnconfigured}!proto.auth.AuthorizedKey {
    const trimmed = std.mem.trim(u8, hex, " \t\r\n");
    if (trimmed.len == 0) return error.UpdateUnconfigured;
    return proto.auth.decodePublicKeyHex(trimmed) catch error.UpdateUnconfigured;
}

/// Returns the compiled-in release verification public key or `error.UpdateUnconfigured`.
pub fn compiledReleasePublicKey() error{UpdateUnconfigured}!proto.auth.AuthorizedKey {
    return parseReleasePublicKey(build_options.release_pubkey);
}

/// Validates that `url` is a bounded, control-char-free `http://` or `https://` URI with a host.
pub fn validateHttpUrl(url: []const u8) error{ UnsupportedUriScheme, InvalidUrl }!void {
    if (url.len == 0 or url.len > max_url_bytes) return error.InvalidUrl;
    for (url) |c| {
        if (c < 0x20 or c == 0x7f) return error.InvalidUrl;
    }

    const uri = std.Uri.parse(url) catch return error.InvalidUrl;
    const is_http = std.mem.eql(u8, uri.scheme, "http");
    const is_https = std.mem.eql(u8, uri.scheme, "https");
    if (!is_http and !is_https) return error.UnsupportedUriScheme;
    if (uri.host == null) return error.InvalidUrl;
}

/// Resolves the signature URL, inserting `.sig` before any query string unless `sig_url_override` is given.
pub fn deriveSigUrlAlloc(
    arena: std.mem.Allocator,
    manifest_url: []const u8,
    sig_url_override: ?[]const u8,
) ![]u8 {
    if (sig_url_override) |override| {
        try validateHttpUrl(override);
        return arena.dupe(u8, override);
    }

    try validateHttpUrl(manifest_url);
    const derived = if (std.mem.findScalar(u8, manifest_url, '?')) |q_idx|
        try std.fmt.allocPrint(arena, "{s}.sig{s}", .{ manifest_url[0..q_idx], manifest_url[q_idx..] })
    else
        try std.fmt.allocPrint(arena, "{s}.sig", .{manifest_url});

    try validateHttpUrl(derived);
    return derived;
}

/// Signs raw `manifest.json` bytes with `manifest_sig_domain` and returns 128 lowercase hex chars.
pub fn signManifestAlloc(
    arena: std.mem.Allocator,
    key_pair: proto.auth.Ed25519.KeyPair,
    manifest_bytes: []const u8,
) ![128]u8 {
    const msg = try arena.alloc(u8, manifest_sig_domain.len + manifest_bytes.len);
    @memcpy(msg[0..manifest_sig_domain.len], manifest_sig_domain);
    @memcpy(msg[manifest_sig_domain.len..], manifest_bytes);

    const sig = try key_pair.sign(msg, null);
    var out_hex: [128]u8 = undefined;
    _ = stdx.hex.encodeLower(&sig.toBytes(), &out_hex);
    return out_hex;
}

/// Verifies a detached 128-hex Ed25519 signature over canonical `manifest.json` bytes.
pub fn verifyManifestSignature(
    arena: std.mem.Allocator,
    release_pk: proto.auth.AuthorizedKey,
    manifest_bytes: []const u8,
    sig_hex_raw: []const u8,
) error{ OutOfMemory, InvalidManifestSignature }!void {
    const trimmed = std.mem.trim(u8, sig_hex_raw, " \t\r\n");
    const sig_bytes = stdx.hex.decodeExact(proto.auth.Ed25519.Signature.encoded_length, trimmed) catch {
        return error.InvalidManifestSignature;
    };

    const msg = try arena.alloc(u8, manifest_sig_domain.len + manifest_bytes.len);
    @memcpy(msg[0..manifest_sig_domain.len], manifest_sig_domain);
    @memcpy(msg[manifest_sig_domain.len..], manifest_bytes);

    const sig = proto.auth.Ed25519.Signature.fromBytes(sig_bytes);
    sig.verify(msg, release_pk.public_key) catch return error.InvalidManifestSignature;
}

/// Enforces semantic version upgrade rules, rejecting same-version or downgrade updates unless `force` is true.
pub fn validateVersionUpgrade(
    current_version_str: []const u8,
    manifest_version_str: []const u8,
    force: bool,
) error{ InvalidVersion, AlreadyUpToDate, VersionDowngrade }!void {
    const current_ver = std.SemanticVersion.parse(current_version_str) catch return error.InvalidVersion;
    const manifest_ver = std.SemanticVersion.parse(manifest_version_str) catch return error.InvalidVersion;

    switch (manifest_ver.order(current_ver)) {
        .gt => return,
        .eq => if (!force) return error.AlreadyUpToDate,
        .lt => if (!force) return error.VersionDowngrade,
    }
}

pub const VerifyManifestError = error{
    OutOfMemory,
    InvalidManifestSignature,
    InvalidManifest,
    InvalidVersion,
    AlreadyUpToDate,
    VersionDowngrade,
    TargetNotFound,
};

/// Verifies manifest signature first, then parses and validates the update plan for `target_name`.
pub fn verifyAndPrepareManifest(
    arena: std.mem.Allocator,
    release_pk: proto.auth.AuthorizedKey,
    current_version: []const u8,
    target_name: []const u8,
    manifest_bytes: []const u8,
    sig_hex_raw: []const u8,
    force: bool,
) VerifyManifestError!PlannedUpdate {
    // Signature MUST be verified over the exact manifest bytes before any JSON parsing.
    try verifyManifestSignature(arena, release_pk, manifest_bytes, sig_hex_raw);

    const manifest = std.json.parseFromSliceLeaky(ReleaseManifest, arena, manifest_bytes, .{
        .ignore_unknown_fields = true,
    }) catch return error.InvalidManifest;

    try validateVersionUpgrade(current_version, manifest.version, force);

    const matched: ReleaseTargetEntry = for (manifest.targets) |entry| {
        if (std.mem.eql(u8, entry.target, target_name)) break entry;
    } else return error.TargetNotFound;

    validateHttpUrl(matched.url) catch return error.InvalidManifest;

    const trimmed_sha = std.mem.trim(u8, matched.sha256, " \t\r\n");
    const expected_sha256 = stdx.hex.decodeExact(32, trimmed_sha) catch return error.InvalidManifest;

    if (matched.size) |sz| {
        if (sz == 0 or sz > max_binary_bytes) return error.InvalidManifest;
    }

    return .{
        .old_version = current_version,
        .new_version = manifest.version,
        .target = matched.target,
        .url = matched.url,
        .expected_sha256 = expected_sha256,
        .expected_size = matched.size,
    };
}

/// Computes the streaming SHA-256 digest and byte size of `path`.
pub fn hashFileSha256(io: std.Io, path: []const u8) !FileDigest {
    const file = try std.Io.Dir.cwd().openFile(io, path, .{ .mode = .read_only });
    defer file.close(io);

    var io_buf: [4096]u8 = undefined;
    var r = file.reader(io, &io_buf);
    var chunk_buf: [8192]u8 = undefined;

    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var total: u64 = 0;

    while (true) {
        const n = try r.interface.readSliceShort(&chunk_buf);
        if (n == 0) break;
        hasher.update(chunk_buf[0..n]);
        total += n;
    }

    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    return .{ .digest = digest, .size = total };
}

/// Streams a downloaded binary from `reader` into `new_path`, verifying size and SHA-256 before committing.
pub fn stageFromReader(
    io: std.Io,
    arena: std.mem.Allocator,
    reader: *std.Io.Reader,
    new_path: []const u8,
    expected_sha256: [32]u8,
    expected_size: ?u64,
    max_bytes: u64,
) !u64 {
    std.Io.Dir.deleteFileAbsolute(io, new_path) catch {};

    const perms: std.Io.File.Permissions = if (builtin.os.tag == .windows)
        .default_file
    else
        .fromMode(0o755);

    var file = try std.Io.Dir.createFileAbsolute(io, new_path, .{
        .exclusive = true,
        .permissions = perms,
    });

    var committed = false;
    defer if (!committed) {
        const prev_cancel = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(prev_cancel);
        std.Io.Dir.deleteFileAbsolute(io, new_path) catch {};
    };

    var file_closed = false;
    defer if (!file_closed) file.close(io);

    const chunk_buf = try arena.alloc(u8, 16 * 1024);
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var total: u64 = 0;

    while (true) {
        const n = reader.readSliceShort(chunk_buf) catch return error.HttpReadFailed;
        if (n == 0) break;

        if (n > max_bytes -| total) return error.PayloadTooLarge;
        hasher.update(chunk_buf[0..n]);
        try file.writeStreamingAll(io, chunk_buf[0..n]);
        total += n;
    }

    if (total == 0) return error.EmptyBinary;
    if (expected_size) |exp| {
        if (total != exp) return error.SizeMismatch;
    }

    var actual: [32]u8 = undefined;
    hasher.final(&actual);
    if (!std.crypto.timing_safe.eql([32]u8, actual, expected_sha256)) {
        return error.Sha256Mismatch;
    }

    if (builtin.os.tag != .windows) {
        try file.setPermissions(io, .fromMode(0o755));
    }
    file.sync(io) catch {};
    file.close(io);
    file_closed = true;
    committed = true;

    return total;
}

/// Atomically replaces `exe_path` with `new_path`, handling Windows running-binary rename semantics with rollback.
pub fn swapBinaryAtomic(
    io: std.Io,
    arena: std.mem.Allocator,
    exe_path: []const u8,
    new_path: []const u8,
    use_windows_semantics: bool,
) !void {
    if (!use_windows_semantics) {
        try std.Io.Dir.renameAbsolute(new_path, exe_path, io);
        return;
    }

    const old_path = try std.fmt.allocPrint(arena, "{s}.old", .{exe_path});
    std.Io.Dir.deleteFileAbsolute(io, old_path) catch {};
    try std.Io.Dir.renameAbsolute(exe_path, old_path, io);
    std.Io.Dir.renameAbsolute(new_path, exe_path, io) catch |err| {
        std.Io.Dir.renameAbsolute(old_path, exe_path, io) catch {};
        return err;
    };
}

/// Best-effort deletion of `{exe_path}.old`.
pub fn cleanupOldBinaryAt(io: std.Io, arena: std.mem.Allocator, exe_path: []const u8) void {
    const old_path = std.fmt.allocPrint(arena, "{s}.old", .{exe_path}) catch return;
    std.Io.Dir.deleteFileAbsolute(io, old_path) catch {};
}

/// Best-effort startup cleanup of `<running_exe>.old` left behind by a prior Windows self-update.
pub fn cleanupCurrentExeOldBinary(io: std.Io, arena: std.mem.Allocator) void {
    const path_buf = arena.alloc(u8, std.Io.Dir.max_path_bytes) catch return;
    const len = std.process.executablePath(io, path_buf) catch return;
    cleanupOldBinaryAt(io, arena, path_buf[0..len]);
}

fn prepareDecompressedReader(
    arena: std.mem.Allocator,
    response: *std.http.Client.Response,
    transfer_buf: []u8,
    decompress: *std.http.Decompress,
) !*std.Io.Reader {
    const decompress_buf: []u8 = switch (response.head.content_encoding) {
        .identity => &.{},
        .zstd => try arena.alloc(u8, std.compress.zstd.default_window_len),
        .deflate, .gzip => try arena.alloc(u8, std.compress.flate.max_window_len),
        .compress => return error.UnsupportedCompressionMethod,
    };
    return response.readerDecompressing(transfer_buf, decompress, decompress_buf);
}

const WatchOutcome = enum {
    timed_out,
    canceled,
};

fn watchPeerReadClose(
    io: std.Io,
    stream: std.Io.net.Stream,
    disconnected: *std.atomic.Value(bool),
) std.Io.Cancelable!void {
    var sink_buf: [1]u8 = undefined;
    var iov = [_][]u8{&sink_buf};
    while (true) {
        const n = stream.read(io, &iov) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => {
                disconnected.store(true, .release);
                return;
            },
        };
        if (n == 0) {
            disconnected.store(true, .release);
            return;
        }
    }
}

fn watchDeadlineOrCancel(
    io: std.Io,
    deadline_ms: u64,
    peer_handle: ?std.Io.net.Socket.Handle,
    peer_disconnected: ?*const std.atomic.Value(bool),
    cancel_flag: ?*const std.atomic.Value(bool),
) WatchOutcome {
    while (true) {
        const now = stdx.time.nowMonotonicMs(io);
        if (now >= deadline_ms) return .timed_out;
        if (cancel_flag) |cf| {
            if (cf.load(.acquire)) return .canceled;
        }
        if (peer_disconnected) |pd| {
            if (pd.load(.acquire)) return .canceled;
        }
        if (peer_handle) |ph| {
            if (stdx.net.isPeerDisconnected(ph)) return .canceled;
        }
        const remaining = deadline_ms - now;
        const step_ms: i64 = @intCast(@min(remaining, 50));
        std.Io.sleep(io, .fromMilliseconds(step_ms), .awake) catch return .canceled;
    }
}

/// Pre-initializes TLS clock and root CA bundle on `client` so an `http://` -> `https://`
/// redirect cannot hit Zig 0.17 `std.http.Client`'s `client.now.?` panic in `Connection.Tls.create`.
fn initHttpClientTls(io: std.Io, client: *std.http.Client) !void {
    if (std.http.Client.disable_tls) return;
    if (client.now != null) return;
    var bundle: std.crypto.Certificate.Bundle = .empty;
    defer bundle.deinit(client.allocator);
    const now = std.Io.Clock.real.now(io);
    bundle.rescan(client.allocator, io, now) catch |err| switch (err) {
        error.Canceled => |e| return e,
        else => return error.CertificateBundleLoadFailure,
    };
    client.now = now;
    std.mem.swap(std.crypto.Certificate.Bundle, &client.ca_bundle, &bundle);
}

fn httpGetUnbounded(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    url: []const u8,
    max_bytes: usize,
) anyerror![]u8 {
    try validateHttpUrl(url);

    var client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer client.deinit();
    try initHttpClientTls(io, &client);

    const uri = try std.Uri.parse(url);
    var req = try client.request(.GET, uri, .{
        .redirect_behavior = .init(5),
        .keep_alive = false,
        .headers = .{ .accept_encoding = .{ .override = "identity" } },
    });
    defer req.deinit();

    try req.sendBodiless();
    const redirect_buf = try arena.alloc(u8, 8192);
    var response = try req.receiveHead(redirect_buf);

    if (response.head.status != .ok) return error.HttpNonOkStatus;
    if (response.head.content_length) |cl| {
        if (cl > max_bytes) return error.PayloadTooLarge;
    }

    const transfer_buf = try arena.alloc(u8, 4096);
    var decompress: std.http.Decompress = undefined;
    const reader = try prepareDecompressedReader(arena, &response, transfer_buf, &decompress);

    var out: std.ArrayList(u8) = .empty;
    const chunk_buf = try arena.alloc(u8, 8192);
    while (true) {
        const n = reader.readSliceShort(chunk_buf) catch return error.HttpReadFailed;
        if (n == 0) break;
        if (n > max_bytes -| out.items.len) return error.PayloadTooLarge;
        try out.appendSlice(arena, chunk_buf[0..n]);
    }
    return out.items;
}

fn httpGetAlloc(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    url: []const u8,
    max_bytes: usize,
    timeout_ms: u32,
    peer_stream: ?std.Io.net.Stream,
    cancel_flag: ?*const std.atomic.Value(bool),
) ![]u8 {
    const Outcome = union(enum) {
        fetch: anyerror![]u8,
        watch: WatchOutcome,
    };
    const deadline_ms = stdx.time.nowMonotonicMs(io) + timeout_ms;
    const peer_handle: ?std.Io.net.Socket.Handle = if (peer_stream) |ps| ps.socket.handle else null;

    var peer_disconnected: std.atomic.Value(bool) = .init(false);
    var peer_watch_group: std.Io.Group = .init;
    defer peer_watch_group.cancel(io);
    if (builtin.os.tag == .windows) {
        if (peer_stream) |ps| {
            peer_watch_group.concurrent(io, watchPeerReadClose, .{ io, ps, &peer_disconnected }) catch {};
        }
    }

    var select_buf: [2]Outcome = undefined;
    var select: std.Io.Select(Outcome) = .init(io, &select_buf);
    defer select.cancelDiscard();

    select.concurrent(.fetch, httpGetUnbounded, .{ io, gpa, arena, url, max_bytes }) catch {
        return httpGetUnbounded(io, gpa, arena, url, max_bytes);
    };
    select.concurrent(.watch, watchDeadlineOrCancel, .{ io, deadline_ms, peer_handle, &peer_disconnected, cancel_flag }) catch {
        select.cancelDiscard();
        return httpGetUnbounded(io, gpa, arena, url, max_bytes);
    };

    return switch (try select.await()) {
        .fetch => |res| res,
        .watch => |why| switch (why) {
            .timed_out => error.HttpTimeout,
            .canceled => error.UpdateCanceled,
        },
    };
}

fn httpDownloadAndStageUnbounded(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    url: []const u8,
    new_path: []const u8,
    expected_sha256: [32]u8,
    expected_size: ?u64,
) anyerror!u64 {
    try validateHttpUrl(url);

    var client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer client.deinit();
    try initHttpClientTls(io, &client);

    const uri = try std.Uri.parse(url);
    var req = try client.request(.GET, uri, .{
        .redirect_behavior = .init(5),
        .keep_alive = false,
        .headers = .{ .accept_encoding = .{ .override = "identity" } },
    });
    defer req.deinit();

    try req.sendBodiless();
    const redirect_buf = try arena.alloc(u8, 8192);
    var response = try req.receiveHead(redirect_buf);

    if (response.head.status != .ok) return error.HttpNonOkStatus;
    if (response.head.content_length) |cl| {
        if (cl > max_binary_bytes) return error.PayloadTooLarge;
    }

    const transfer_buf = try arena.alloc(u8, 8192);
    var decompress: std.http.Decompress = undefined;
    const reader = try prepareDecompressedReader(arena, &response, transfer_buf, &decompress);

    return stageFromReader(io, arena, reader, new_path, expected_sha256, expected_size, max_binary_bytes);
}

fn httpDownloadAndStage(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    url: []const u8,
    new_path: []const u8,
    expected_sha256: [32]u8,
    expected_size: ?u64,
    timeout_ms: u32,
    peer_stream: ?std.Io.net.Stream,
    cancel_flag: ?*const std.atomic.Value(bool),
) !u64 {
    const Outcome = union(enum) {
        fetch: anyerror!u64,
        watch: WatchOutcome,
    };
    const deadline_ms = stdx.time.nowMonotonicMs(io) + timeout_ms;
    const peer_handle: ?std.Io.net.Socket.Handle = if (peer_stream) |ps| ps.socket.handle else null;

    var peer_disconnected: std.atomic.Value(bool) = .init(false);
    var peer_watch_group: std.Io.Group = .init;
    defer peer_watch_group.cancel(io);
    if (builtin.os.tag == .windows) {
        if (peer_stream) |ps| {
            peer_watch_group.concurrent(io, watchPeerReadClose, .{ io, ps, &peer_disconnected }) catch {};
        }
    }

    var select_buf: [2]Outcome = undefined;
    var select: std.Io.Select(Outcome) = .init(io, &select_buf);
    defer select.cancelDiscard();

    select.concurrent(
        .fetch,
        httpDownloadAndStageUnbounded,
        .{ io, gpa, arena, url, new_path, expected_sha256, expected_size },
    ) catch {
        return httpDownloadAndStageUnbounded(io, gpa, arena, url, new_path, expected_sha256, expected_size);
    };
    select.concurrent(.watch, watchDeadlineOrCancel, .{ io, deadline_ms, peer_handle, &peer_disconnected, cancel_flag }) catch {
        select.cancelDiscard();
        return httpDownloadAndStageUnbounded(io, gpa, arena, url, new_path, expected_sha256, expected_size);
    };

    return switch (try select.await()) {
        .fetch => |res| res,
        .watch => |why| switch (why) {
            .timed_out => error.HttpTimeout,
            .canceled => error.UpdateCanceled,
        },
    };
}

/// Strips the Linux `/proc/self/exe` `" (deleted)"` suffix when the underlying binary was already unlinked/replaced.
pub fn stripLinuxDeletedSuffix(path: []const u8) []const u8 {
    const suffix = " (deleted)";
    if (path.len > suffix.len and std.mem.endsWith(u8, path, suffix)) {
        return path[0 .. path.len - suffix.len];
    }
    return path;
}

/// Executes a full verified self-update: fetches & verifies signed manifest, streams and checks
/// binary SHA-256 into `<exe>.new`, and atomically swaps it into place.
pub fn performSelfUpdate(
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    params: proto.rpc.AgentUpdateParams,
    peer_stream: ?std.Io.net.Stream,
    cancel_flag: ?*const std.atomic.Value(bool),
) !UpdateResult {
    const release_pk = try compiledReleasePublicKey();
    try validateHttpUrl(params.manifest_url);
    const sig_url = try deriveSigUrlAlloc(arena, params.manifest_url, params.sig_url);

    const manifest_bytes = try httpGetAlloc(
        io,
        gpa,
        arena,
        params.manifest_url,
        max_manifest_bytes,
        metadata_http_timeout_ms,
        peer_stream,
        cancel_flag,
    );
    const sig_bytes = try httpGetAlloc(
        io,
        gpa,
        arena,
        sig_url,
        max_sig_bytes,
        metadata_http_timeout_ms,
        peer_stream,
        cancel_flag,
    );

    const planned = try verifyAndPrepareManifest(
        arena,
        release_pk,
        proto.agent_version,
        currentTargetName(),
        manifest_bytes,
        sig_bytes,
        params.force,
    );

    const path_buf = try arena.alloc(u8, std.Io.Dir.max_path_bytes);
    const exe_len = try std.process.executablePath(io, path_buf);
    var exe_path: []const u8 = path_buf[0..exe_len];
    if (builtin.os.tag == .linux and !stdx.fs.fileExists(io, exe_path)) {
        exe_path = stripLinuxDeletedSuffix(exe_path);
    }

    const new_path = try std.fmt.allocPrint(arena, "{s}.new", .{exe_path});
    errdefer std.Io.Dir.deleteFileAbsolute(io, new_path) catch {};
    _ = try httpDownloadAndStage(
        io,
        gpa,
        arena,
        planned.url,
        new_path,
        planned.expected_sha256,
        planned.expected_size,
        binary_http_timeout_ms,
        peer_stream,
        cancel_flag,
    );

    try swapBinaryAtomic(io, arena, exe_path, new_path, builtin.os.tag == .windows);

    return .{
        .old_version = planned.old_version,
        .new_version = planned.new_version,
        .target = planned.target,
    };
}

test "parseReleasePublicKey fails closed on empty, placeholder, or invalid keys" {
    const io = std.testing.io;
    try std.testing.expectError(error.UpdateUnconfigured, parseReleasePublicKey(""));
    try std.testing.expectError(error.UpdateUnconfigured, parseReleasePublicKey("   \n"));
    try std.testing.expectError(error.UpdateUnconfigured, parseReleasePublicKey("deadbeef"));
    try std.testing.expectError(
        error.UpdateUnconfigured,
        parseReleasePublicKey("0000000000000000000000000000000000000000000000000000000000000000"),
    );

    const kp = proto.auth.Ed25519.KeyPair.generate(io);
    var pk_hex: [64]u8 = undefined;
    _ = stdx.hex.encodeLower(&kp.public_key.toBytes(), &pk_hex);
    const parsed = try parseReleasePublicKey(&pk_hex);
    try std.testing.expectEqualSlices(u8, &kp.public_key.toBytes(), &parsed.public_key.toBytes());
}

test "validateHttpUrl and deriveSigUrlAlloc handle schemes, control chars, and queries" {
    var arena_impl: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();

    try validateHttpUrl("https://releases.example.com/beacon/manifest.json");
    try validateHttpUrl("http://127.0.0.1:8080/manifest.json?token=abc");
    try std.testing.expectError(error.UnsupportedUriScheme, validateHttpUrl("file:///etc/passwd"));
    try std.testing.expectError(error.UnsupportedUriScheme, validateHttpUrl("ws://127.0.0.1:8080/x"));
    try std.testing.expectError(error.InvalidUrl, validateHttpUrl(""));
    try std.testing.expectError(error.InvalidUrl, validateHttpUrl("https://example.com/\nbad"));

    const s1 = try deriveSigUrlAlloc(arena, "https://example.com/v1/manifest.json", null);
    try std.testing.expectEqualStrings("https://example.com/v1/manifest.json.sig", s1);

    const s2 = try deriveSigUrlAlloc(arena, "https://example.com/manifest.json?sig=1", null);
    try std.testing.expectEqualStrings("https://example.com/manifest.json.sig?sig=1", s2);

    const s3 = try deriveSigUrlAlloc(arena, "https://example.com/manifest.json", "https://cdn.example.com/custom.sig");
    try std.testing.expectEqualStrings("https://cdn.example.com/custom.sig", s3);
}

test "verifyAndPrepareManifest enforces signature, semver downgrade protection, and force override" {
    const gpa = std.testing.allocator;
    var arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    const release_kp = proto.auth.Ed25519.KeyPair.generate(io);
    const other_kp = proto.auth.Ed25519.KeyPair.generate(io);

    var pk_hex: [64]u8 = undefined;
    _ = stdx.hex.encodeLower(&release_kp.public_key.toBytes(), &pk_hex);
    const release_pk = try parseReleasePublicKey(&pk_hex);

    var other_pk_hex: [64]u8 = undefined;
    _ = stdx.hex.encodeLower(&other_kp.public_key.toBytes(), &other_pk_hex);
    const other_pk = try parseReleasePublicKey(&other_pk_hex);

    const sample_digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const manifest: ReleaseManifest = .{
        .version = "0.2.0",
        .targets = &.{.{
            .target = "aarch64-macos",
            .url = "https://releases.example.com/v0.2.0/beacond-aarch64-macos",
            .sha256 = sample_digest,
            .size = 1024,
        }},
    };
    const manifest_bytes = try proto.rpc.encodeJsonAlloc(arena, manifest);
    const sig_hex = try signManifestAlloc(arena, release_kp, manifest_bytes);

    // 1. Valid upgrade succeeds.
    const planned = try verifyAndPrepareManifest(
        arena,
        release_pk,
        "0.1.0",
        "aarch64-macos",
        manifest_bytes,
        &sig_hex,
        false,
    );
    try std.testing.expectEqualStrings("0.2.0", planned.new_version);
    try std.testing.expectEqual(@as(?u64, 1024), planned.expected_size);

    // 2. Wrong verification key rejected.
    try std.testing.expectError(
        error.InvalidManifestSignature,
        verifyAndPrepareManifest(arena, other_pk, "0.1.0", "aarch64-macos", manifest_bytes, &sig_hex, false),
    );

    // 3. Tampered manifest rejected before parsing.
    const tampered = try arena.dupe(u8, manifest_bytes);
    tampered[tampered.len - 2] = ' ';
    try std.testing.expectError(
        error.InvalidManifestSignature,
        verifyAndPrepareManifest(arena, release_pk, "0.1.0", "aarch64-macos", tampered, &sig_hex, false),
    );

    // 4. Same version and downgrade rejected unless force = true.
    try std.testing.expectError(
        error.AlreadyUpToDate,
        verifyAndPrepareManifest(arena, release_pk, "0.2.0", "aarch64-macos", manifest_bytes, &sig_hex, false),
    );
    try std.testing.expectError(
        error.VersionDowngrade,
        verifyAndPrepareManifest(arena, release_pk, "0.3.0", "aarch64-macos", manifest_bytes, &sig_hex, false),
    );
    const forced = try verifyAndPrepareManifest(
        arena,
        release_pk,
        "0.3.0",
        "aarch64-macos",
        manifest_bytes,
        &sig_hex,
        true,
    );
    try std.testing.expectEqualStrings("0.2.0", forced.new_version);

    // 5. Missing target rejected.
    try std.testing.expectError(
        error.TargetNotFound,
        verifyAndPrepareManifest(arena, release_pk, "0.1.0", "x86_64-linux-musl", manifest_bytes, &sig_hex, false),
    );
}

test "stageFromReader, swapBinaryAtomic, and cleanupOldBinaryAt handle POSIX, Windows semantics, and rollback" {
    const gpa = std.testing.allocator;
    var arena_impl: std.heap.ArenaAllocator = .init(gpa);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    var rand_bytes: [8]u8 = undefined;
    io.random(&rand_bytes);
    var rand_hex: [16]u8 = undefined;
    _ = stdx.hex.encodeLower(&rand_bytes, &rand_hex);
    const tmp_dir = try std.fmt.allocPrint(arena, "/tmp/beacon-updater-test-{s}", .{rand_hex});
    try std.Io.Dir.cwd().createDirPath(io, tmp_dir);
    defer std.Io.Dir.cwd().deleteTree(io, tmp_dir) catch {};

    const exe_path = try std.fmt.allocPrint(arena, "{s}/beacond", .{tmp_dir});
    const new_path = try std.fmt.allocPrint(arena, "{s}/beacond.new", .{tmp_dir});
    const old_path = try std.fmt.allocPrint(arena, "{s}/beacond.old", .{tmp_dir});

    const v1_bytes = "binary-v1";
    const v2_bytes = "binary-v2-payload";
    var v2_sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(v2_bytes, &v2_sha, .{});

    // Write initial v1 binary.
    try stdx.fs.writeFilePublic(io, exe_path, v1_bytes, true);

    // 1. Tampered digest deletes .new and returns Sha256Mismatch.
    var bad_sha = v2_sha;
    bad_sha[0] ^= 0xff;
    var r_bad: std.Io.Reader = .fixed(v2_bytes);
    try std.testing.expectError(
        error.Sha256Mismatch,
        stageFromReader(io, arena, &r_bad, new_path, bad_sha, v2_bytes.len, max_binary_bytes),
    );
    try std.testing.expect(!stdx.fs.fileExists(io, new_path));

    // 2. Oversize payload deletes .new and returns PayloadTooLarge.
    var r_big: std.Io.Reader = .fixed(v2_bytes);
    try std.testing.expectError(
        error.PayloadTooLarge,
        stageFromReader(io, arena, &r_big, new_path, v2_sha, null, 4),
    );
    try std.testing.expect(!stdx.fs.fileExists(io, new_path));

    // 3. Size mismatch deletes .new and returns SizeMismatch.
    var r_sz: std.Io.Reader = .fixed(v2_bytes);
    try std.testing.expectError(
        error.SizeMismatch,
        stageFromReader(io, arena, &r_sz, new_path, v2_sha, 999, max_binary_bytes),
    );
    try std.testing.expect(!stdx.fs.fileExists(io, new_path));

    // 4. Valid stage + Windows-style swap leaves v1 at .old, then cleanup removes .old.
    var r_ok: std.Io.Reader = .fixed(v2_bytes);
    const written = try stageFromReader(io, arena, &r_ok, new_path, v2_sha, v2_bytes.len, max_binary_bytes);
    try std.testing.expectEqual(@as(u64, v2_bytes.len), written);

    try swapBinaryAtomic(io, arena, exe_path, new_path, true);
    try std.testing.expect(!stdx.fs.fileExists(io, new_path));
    try std.testing.expect(stdx.fs.fileExists(io, old_path));

    const cur = try stdx.fs.readFileAllocZ(io, arena, exe_path, 1024);
    try std.testing.expectEqualStrings(v2_bytes, cur);

    cleanupOldBinaryAt(io, arena, exe_path);
    try std.testing.expect(!stdx.fs.fileExists(io, old_path));

    // 5. Rollback when second rename in Windows swap fails (new_path missing): exe stays intact.
    try std.testing.expectError(
        error.FileNotFound,
        swapBinaryAtomic(io, arena, exe_path, new_path, true),
    );
    const restored = try stdx.fs.readFileAllocZ(io, arena, exe_path, 1024);
    try std.testing.expectEqualStrings(v2_bytes, restored);

    // 6. POSIX-style swap overwrites exe atomically with no .old left behind.
    const v3_bytes = "binary-v3";
    var v3_sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(v3_bytes, &v3_sha, .{});
    var r_v3: std.Io.Reader = .fixed(v3_bytes);
    _ = try stageFromReader(io, arena, &r_v3, new_path, v3_sha, v3_bytes.len, max_binary_bytes);
    try swapBinaryAtomic(io, arena, exe_path, new_path, false);

    const cur_v3 = try stdx.fs.readFileAllocZ(io, arena, exe_path, 1024);
    try std.testing.expectEqualStrings(v3_bytes, cur_v3);
    try std.testing.expect(!stdx.fs.fileExists(io, new_path));
    try std.testing.expect(!stdx.fs.fileExists(io, old_path));
}

test "stripLinuxDeletedSuffix strips Linux /proc/self/exe deleted suffix safely" {
    try std.testing.expectEqualStrings("/usr/local/bin/beacond", stripLinuxDeletedSuffix("/usr/local/bin/beacond (deleted)"));
    try std.testing.expectEqualStrings("/usr/local/bin/beacond", stripLinuxDeletedSuffix("/usr/local/bin/beacond"));
    try std.testing.expectEqualStrings(" (deleted)", stripLinuxDeletedSuffix(" (deleted)"));
}

test "watchDeadlineOrCancel detects timeout, cancel_flag, and peer_disconnected promptly" {
    const io = std.testing.io;

    // 1. Immediate cancel_flag returns .canceled without waiting for deadline.
    var cancel_flag: std.atomic.Value(bool) = .init(true);
    const t0 = stdx.time.nowMonotonicMs(io);
    const res_cancel = watchDeadlineOrCancel(io, t0 + 10_000, null, null, &cancel_flag);
    try std.testing.expectEqual(WatchOutcome.canceled, res_cancel);
    try std.testing.expect((stdx.time.nowMonotonicMs(io) -| t0) < 500);

    // 2. peer_disconnected flag returns .canceled promptly.
    var peer_disc: std.atomic.Value(bool) = .init(true);
    const t_disc = stdx.time.nowMonotonicMs(io);
    const res_disc = watchDeadlineOrCancel(io, t_disc + 10_000, null, &peer_disc, null);
    try std.testing.expectEqual(WatchOutcome.canceled, res_disc);
    try std.testing.expect((stdx.time.nowMonotonicMs(io) -| t_disc) < 500);

    // 3. Short deadline returns .timed_out cleanly.
    var no_cancel: std.atomic.Value(bool) = .init(false);
    const t1 = stdx.time.nowMonotonicMs(io);
    const res_to = watchDeadlineOrCancel(io, t1 + 40, null, null, &no_cancel);
    try std.testing.expectEqual(WatchOutcome.timed_out, res_to);
}

test "initHttpClientTls pre-populates client.now for http->https redirects" {
    const io = std.testing.io;
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();

    try std.testing.expect(client.now == null);
    try initHttpClientTls(io, &client);
    try std.testing.expect(client.now != null);
}
