const std = @import("std");
const stdx = @import("stdx");
const proto = @import("proto.zig");
const rpc = @import("rpc.zig");

pub const Ed25519 = std.crypto.sign.Ed25519;
pub const Sha256 = std.crypto.hash.sha2.Sha256;

pub const key_id_bytes_len: usize = 8;
pub const nonce_bytes_len: usize = 16;

pub const AuthError = error{
    TargetNodeMismatch,
    UnknownKeyId,
    TimestampSkew,
    InvalidHex,
    FieldTooLong,
    InvalidSignature,
    ReplayDetected,
    RateLimited,
    OutOfMemory,
};

pub const AuthorizedKey = struct {
    key_id: [key_id_bytes_len]u8,
    public_key: Ed25519.PublicKey,
};

pub const NonceEntry = struct {
    nonce: [nonce_bytes_len]u8 = @splat(0),
    seen_at_mono_sec: u64 = 0,
    occupied: bool = false,
};

/// Fixed-capacity bounded replay protection ring buffer using monotonic timestamps for slot TTL
/// so backward wall-clock/NTP adjustments cannot lock out legitimate RPCs.
pub const NonceCache = struct {
    mutex: std.Io.Mutex = .init,
    write_idx: usize = 0,
    entries: [proto.max_nonce_entries]NonceEntry = @splat(NonceEntry{}),

    pub fn init() NonceCache {
        return .{};
    }

    fn isEntryActive(entry: NonceEntry, now_mono_sec: u64) bool {
        if (!entry.occupied) return false;
        const elapsed = now_mono_sec -| entry.seen_at_mono_sec;
        return elapsed <= @as(u64, @intCast(proto.nonce_ttl_sec));
    }

    pub fn checkAndInsert(
        self: *NonceCache,
        io: std.Io,
        nonce: [nonce_bytes_len]u8,
        ts: i64,
        now_sec: i64,
    ) error{ ReplayDetected, RateLimited }!void {
        _ = ts;
        _ = now_sec;
        const now_mono_sec = stdx.time.nowMonotonicMs(io) / 1000;
        return self.checkAndInsertAt(io, nonce, now_mono_sec);
    }

    pub fn checkAndInsertAt(
        self: *NonceCache,
        io: std.Io,
        nonce: [nonce_bytes_len]u8,
        now_mono_sec: u64,
    ) error{ ReplayDetected, RateLimited }!void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        for (&self.entries) |entry| {
            if (!isEntryActive(entry, now_mono_sec)) continue;
            if (std.mem.eql(u8, &entry.nonce, &nonce)) {
                return error.ReplayDetected;
            }
        }

        const slot = &self.entries[self.write_idx];
        if (isEntryActive(slot.*, now_mono_sec)) {
            return error.RateLimited;
        }

        slot.* = .{ .nonce = nonce, .seen_at_mono_sec = now_mono_sec, .occupied = true };
        self.write_idx = (self.write_idx + 1) % proto.max_nonce_entries;
    }
};

/// Computes the canonical 8-byte key ID prefix from a 32-byte Ed25519 public key.
pub fn keyIdFromPublicBytes(pub_bytes: [Ed25519.PublicKey.encoded_length]u8) [key_id_bytes_len]u8 {
    return pub_bytes[0..key_id_bytes_len].*;
}

pub const DecodeKeyError = stdx.hex.DecodeError || error{
    PlaceholderKeyRejected,
    NonCanonical,
    IdentityElement,
    WeakPublicKey,
    KeyMismatch,
    InvalidEncoding,
};

pub const BuildSigningInputError = error{
    FieldTooLong,
    OutOfMemory,
};

/// Decodes and validates a 64-char hex Ed25519 public key, rejecting all-zero placeholders.
pub fn decodePublicKeyHex(hex_str: []const u8) DecodeKeyError!AuthorizedKey {
    const trimmed = std.mem.trim(u8, hex_str, " \t\r\n");
    const pub_bytes = try stdx.hex.decodeExact(Ed25519.PublicKey.encoded_length, trimmed);
    const zero_key: [Ed25519.PublicKey.encoded_length]u8 = @splat(0);
    if (std.mem.eql(u8, &pub_bytes, &zero_key)) {
        return error.PlaceholderKeyRejected;
    }
    const pk = try Ed25519.PublicKey.fromBytes(pub_bytes);
    return .{
        .key_id = keyIdFromPublicBytes(pub_bytes),
        .public_key = pk,
    };
}

/// Decodes a 128-char hex Ed25519 secret key into a validated `Ed25519.KeyPair`.
pub fn decodeKeyPairHex(hex_str: []const u8) DecodeKeyError!Ed25519.KeyPair {
    const trimmed = std.mem.trim(u8, hex_str, " \t\r\n");
    const sk_bytes = try stdx.hex.decodeExact(Ed25519.SecretKey.encoded_length, trimmed);
    const sk = try Ed25519.SecretKey.fromBytes(sk_bytes);
    return Ed25519.KeyPair.fromSecretKey(sk);
}

/// Builds the canonical signing byte vector bound to target node, key ID, timestamp, nonce, method, and params hash.
pub fn buildSigningInputAlloc(
    allocator: std.mem.Allocator,
    ts: i64,
    nonce: [nonce_bytes_len]u8,
    key_id: [key_id_bytes_len]u8,
    target_node_id: []const u8,
    method: []const u8,
    params_json: []const u8,
) BuildSigningInputError![]u8 {
    if (target_node_id.len > std.math.maxInt(u16) or method.len > std.math.maxInt(u16)) {
        return error.FieldTooLong;
    }

    var params_digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(params_json, &params_digest, .{});

    const prefix = "beacon-v1\n";
    const total_len =
        prefix.len +
        8 + // ts (i64 BE)
        nonce_bytes_len +
        key_id_bytes_len +
        2 + target_node_id.len +
        2 + method.len +
        Sha256.digest_length;

    const buf = try allocator.alloc(u8, total_len);
    var pos: usize = 0;

    @memcpy(buf[pos..][0..prefix.len], prefix);
    pos += prefix.len;

    std.mem.writeInt(i64, buf[pos..][0..8], ts, .big);
    pos += 8;

    @memcpy(buf[pos..][0..nonce_bytes_len], &nonce);
    pos += nonce_bytes_len;

    @memcpy(buf[pos..][0..key_id_bytes_len], &key_id);
    pos += key_id_bytes_len;

    std.mem.writeInt(u16, buf[pos..][0..2], @intCast(target_node_id.len), .big);
    pos += 2;
    @memcpy(buf[pos..][0..target_node_id.len], target_node_id);
    pos += target_node_id.len;

    std.mem.writeInt(u16, buf[pos..][0..2], @intCast(method.len), .big);
    pos += 2;
    @memcpy(buf[pos..][0..method.len], method);
    pos += method.len;

    @memcpy(buf[pos..][0..Sha256.digest_length], &params_digest);
    pos += Sha256.digest_length;

    std.debug.assert(pos == total_len);
    return buf;
}

/// Signs an RPC request envelope using `key_pair` and a fresh random nonce.
pub fn signRequestAlloc(
    io: std.Io,
    allocator: std.mem.Allocator,
    key_pair: Ed25519.KeyPair,
    target_node_id: []const u8,
    method: []const u8,
    params_json: []const u8,
) !rpc.RequestEnvelope {
    const ts = stdx.time.nowUnixSec(io);
    var nonce: [nonce_bytes_len]u8 = undefined;
    io.random(&nonce);
    return signRequestWithParamsAlloc(allocator, key_pair, ts, nonce, target_node_id, method, params_json);
}

/// Deterministic signing helper (used by `signRequestAlloc` and tests).
pub fn signRequestWithParamsAlloc(
    allocator: std.mem.Allocator,
    key_pair: Ed25519.KeyPair,
    ts: i64,
    nonce: [nonce_bytes_len]u8,
    target_node_id: []const u8,
    method: []const u8,
    params_json: []const u8,
) !rpc.RequestEnvelope {
    const key_id = keyIdFromPublicBytes(key_pair.public_key.toBytes());
    const signing_input = try buildSigningInputAlloc(
        allocator,
        ts,
        nonce,
        key_id,
        target_node_id,
        method,
        params_json,
    );
    defer allocator.free(signing_input);

    const sig = try key_pair.sign(signing_input, null);

    const id_hex = try allocator.alloc(u8, nonce_bytes_len * 2);
    _ = stdx.hex.encodeLower(&nonce, id_hex);

    const nonce_hex = try allocator.alloc(u8, nonce_bytes_len * 2);
    _ = stdx.hex.encodeLower(&nonce, nonce_hex);

    const key_id_hex = try allocator.alloc(u8, key_id_bytes_len * 2);
    _ = stdx.hex.encodeLower(&key_id, key_id_hex);

    const sig_hex = try allocator.alloc(u8, Ed25519.Signature.encoded_length * 2);
    _ = stdx.hex.encodeLower(&sig.toBytes(), sig_hex);

    return .{
        .id = id_hex,
        .target_node_id = try allocator.dupe(u8, target_node_id),
        .ts = ts,
        .nonce = nonce_hex,
        .key_id = key_id_hex,
        .method = try allocator.dupe(u8, method),
        .params_json = try allocator.dupe(u8, params_json),
        .sig = sig_hex,
    };
}

/// Fail-closed verification of an incoming `RequestEnvelope`.
/// Strictly checks node binding, key ID, clock skew, and Ed25519 signature BEFORE mutating `NonceCache`.
pub fn verifyRequest(
    io: std.Io,
    allocator: std.mem.Allocator,
    cache: *NonceCache,
    req: rpc.RequestEnvelope,
    expected_node_id: []const u8,
    authorized_keys: []const AuthorizedKey,
    now_sec: i64,
) AuthError!void {
    if (!std.mem.eql(u8, req.target_node_id, expected_node_id)) {
        return error.TargetNodeMismatch;
    }

    const key_id = stdx.hex.decodeExact(key_id_bytes_len, req.key_id) catch return error.InvalidHex;
    const nonce = stdx.hex.decodeExact(nonce_bytes_len, req.nonce) catch return error.InvalidHex;
    const sig_bytes = stdx.hex.decodeExact(Ed25519.Signature.encoded_length, req.sig) catch return error.InvalidHex;

    var matched_key: ?Ed25519.PublicKey = null;
    for (authorized_keys) |ak| {
        if (std.mem.eql(u8, &ak.key_id, &key_id)) {
            matched_key = ak.public_key;
            break;
        }
    }
    const pub_key = matched_key orelse return error.UnknownKeyId;

    const diff: i128 = @as(i128, now_sec) - @as(i128, req.ts);
    const skew: i128 = if (diff < 0) -diff else diff;
    if (skew > proto.max_skew_sec) {
        return error.TimestampSkew;
    }

    const signing_input = try buildSigningInputAlloc(
        allocator,
        req.ts,
        nonce,
        key_id,
        req.target_node_id,
        req.method,
        req.params_json,
    );
    defer allocator.free(signing_input);

    const sig = Ed25519.Signature.fromBytes(sig_bytes);
    sig.verify(signing_input, pub_key) catch return error.InvalidSignature;

    try cache.checkAndInsert(io, nonce, req.ts, now_sec);
}

test "auth verify succeeds and blocks tampering, cross-node replay, skew, replay, and cache poisoning" {
    var arena_impl: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    const kp = Ed25519.KeyPair.generate(io);
    var pub_hex: [Ed25519.PublicKey.encoded_length * 2]u8 = undefined;
    _ = stdx.hex.encodeLower(&kp.public_key.toBytes(), &pub_hex);

    const auth_key = try decodePublicKeyHex(&pub_hex);
    const authorized = [_]AuthorizedKey{auth_key};
    var cache = NonceCache.init();

    const now: i64 = 1_800_000_000;
    const nonce1: [nonce_bytes_len]u8 = @splat(1);
    const req = try signRequestWithParamsAlloc(arena, kp, now, nonce1, "mac-local", "health.get", "{}");

    // 1. Valid request succeeds.
    try verifyRequest(io, arena, &cache, req, "mac-local", &authorized, now);

    // 2. Duplicate nonce is rejected as replay.
    try std.testing.expectError(
        error.ReplayDetected,
        verifyRequest(io, arena, &cache, req, "mac-local", &authorized, now + 5),
    );

    // 3. Cross-node replay targeting a different node_id is rejected.
    try std.testing.expectError(
        error.TargetNodeMismatch,
        verifyRequest(io, arena, &cache, req, "ubuntu-1", &authorized, now),
    );

    // 4. Timestamp skew > 30s is rejected.
    const nonce2: [nonce_bytes_len]u8 = @splat(2);
    const stale_req = try signRequestWithParamsAlloc(arena, kp, now - 31, nonce2, "mac-local", "health.get", "{}");
    try std.testing.expectError(
        error.TimestampSkew,
        verifyRequest(io, arena, &cache, stale_req, "mac-local", &authorized, now),
    );

    // 5. Tampered params fail signature verification.
    const nonce3: [nonce_bytes_len]u8 = @splat(3);
    var tampered = try signRequestWithParamsAlloc(arena, kp, now, nonce3, "mac-local", "health.get", "{}");
    tampered.params_json = "{\"x\":1}";
    try std.testing.expectError(
        error.InvalidSignature,
        verifyRequest(io, arena, &cache, tampered, "mac-local", &authorized, now),
    );

    // 6. Unauthenticated bad-signature flood does NOT evict valid cached nonces.
    const valid_nonce: [nonce_bytes_len]u8 = @splat(4);
    const valid_req = try signRequestWithParamsAlloc(arena, kp, now, valid_nonce, "mac-local", "health.get", "{}");
    try verifyRequest(io, arena, &cache, valid_req, "mac-local", &authorized, now);

    var i: usize = 0;
    while (i < proto.max_nonce_entries + 32) : (i += 1) {
        var flood_nonce: [nonce_bytes_len]u8 = @splat(0);
        std.mem.writeInt(u64, flood_nonce[0..8], @intCast(i + 100), .big);
        var bad_req = try signRequestWithParamsAlloc(arena, kp, now, flood_nonce, "mac-local", "health.get", "{}");
        bad_req.params_json = "{\"tampered\":true}";
        try std.testing.expectError(
            error.InvalidSignature,
            verifyRequest(io, arena, &cache, bad_req, "mac-local", &authorized, now),
        );
    }

    // Valid nonce must still be remembered and rejected as ReplayDetected!
    try std.testing.expectError(
        error.ReplayDetected,
        verifyRequest(io, arena, &cache, valid_req, "mac-local", &authorized, now + 10),
    );
}

test "auth verify handles extreme i64 timestamps without overflow and tracks epoch-0 replays" {
    var arena_impl: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    const kp = Ed25519.KeyPair.generate(io);
    var pub_hex: [Ed25519.PublicKey.encoded_length * 2]u8 = undefined;
    _ = stdx.hex.encodeLower(&kp.public_key.toBytes(), &pub_hex);

    const auth_key = try decodePublicKeyHex(&pub_hex);
    const authorized = [_]AuthorizedKey{auth_key};
    var cache = NonceCache.init();

    const now: i64 = 1_800_000_000;
    const n_min: [nonce_bytes_len]u8 = @splat(0x11);
    const req_min = try signRequestWithParamsAlloc(arena, kp, std.math.minInt(i64), n_min, "mac-local", "health.get", "{}");
    try std.testing.expectError(
        error.TimestampSkew,
        verifyRequest(io, arena, &cache, req_min, "mac-local", &authorized, now),
    );

    const n_max: [nonce_bytes_len]u8 = @splat(0x22);
    const req_max = try signRequestWithParamsAlloc(arena, kp, std.math.maxInt(i64), n_max, "mac-local", "health.get", "{}");
    try std.testing.expectError(
        error.TimestampSkew,
        verifyRequest(io, arena, &cache, req_max, "mac-local", &authorized, -100),
    );

    // Epoch-0 signed request on a clockless host must still be tracked and rejected on replay.
    const n_zero: [nonce_bytes_len]u8 = @splat(0x33);
    const req_zero = try signRequestWithParamsAlloc(arena, kp, 0, n_zero, "mac-local", "health.get", "{}");
    var zero_cache = NonceCache.init();
    try verifyRequest(io, arena, &zero_cache, req_zero, "mac-local", &authorized, 0);
    try std.testing.expectError(
        error.ReplayDetected,
        verifyRequest(io, arena, &zero_cache, req_zero, "mac-local", &authorized, 5),
    );
}

test "NonceCache uses monotonic TTL and does not lock out on backward wall-clock steps" {
    const io = std.testing.io;
    var cache = NonceCache.init();

    var i: usize = 0;
    while (i < proto.max_nonce_entries) : (i += 1) {
        var n: [nonce_bytes_len]u8 = @splat(0);
        std.mem.writeInt(u64, n[0..8], @intCast(i + 1), .big);
        try cache.checkAndInsertAt(io, n, 1000);
    }

    const extra: [nonce_bytes_len]u8 = @splat(0xAA);
    // Still within 60s monotonic TTL -> rate limited.
    try std.testing.expectError(error.RateLimited, cache.checkAndInsertAt(io, extra, 1060));
    // After 60s monotonic TTL -> oldest slot expires and new nonce succeeds.
    try cache.checkAndInsertAt(io, extra, 1061);
    // Replaying that new nonce at 1065 is still rejected.
    try std.testing.expectError(error.ReplayDetected, cache.checkAndInsertAt(io, extra, 1065));
}
