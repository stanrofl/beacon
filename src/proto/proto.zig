const build_options = @import("build_options");

pub const frame = @import("frame.zig");
pub const auth = @import("auth.zig");
pub const rpc = @import("rpc.zig");

pub const magic = [2]u8{ 'B', 'C' };
pub const protocol_version: u8 = 1;
pub const header_len: usize = 12;
pub const max_frame_bytes: u32 = 4 * 1024 * 1024;
pub const max_concurrent_rpcs: usize = 32;
pub const max_nonce_entries: usize = 4096;
pub const max_skew_sec: i64 = 30;
pub const nonce_ttl_sec: i64 = 60;
pub const agent_version: []const u8 = build_options.agent_version;

test {
    _ = frame;
    _ = auth;
    _ = rpc;
}
