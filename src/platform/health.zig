const std = @import("std");
const builtin = @import("builtin");
const stdx = @import("stdx");
const proto = @import("proto");

pub const CpuTicks = struct {
    active: u64,
    total: u64,
};

pub const StaticSnapshot = struct {
    hostname: []const u8,
    uptime_sec: u64,
    mem_used_bytes: u64,
    mem_total_bytes: u64,
    disks: []const proto.rpc.DiskUsage,
};

const os_impl = switch (builtin.os.tag) {
    .linux => @import("health_linux.zig"),
    .macos => @import("health_darwin.zig"),
    .windows => @import("health_windows.zig"),
    else => @compileError("Unsupported OS for Beacon health telemetry"),
};

/// Computes CPU utilization in hundredths of a percent (`0..10000`) from two cumulative snapshots.
pub fn computeCpuPercentX100(prev: CpuTicks, curr: CpuTicks) u32 {
    const delta_total = curr.total -| prev.total;
    if (delta_total == 0) return 0;
    const delta_active = @min(curr.active -| prev.active, delta_total);
    const scaled = (@as(u128, delta_active) * 10_000) / @as(u128, delta_total);
    return @intCast(@min(scaled, 10_000));
}

/// Maintains a 1 Hz background CPU usage sampler and captures live OS health snapshots.
pub const HealthSampler = struct {
    io: std.Io,
    cpu_x100: std.atomic.Value(u32) = .init(0),
    stop_flag: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    pub fn init(io: std.Io) HealthSampler {
        var self: HealthSampler = .{ .io = io };
        const t0 = os_impl.readCpuTicks(io) catch CpuTicks{ .active = 0, .total = 0 };
        stdx.time.sleepMs(io, 50);
        const t1 = os_impl.readCpuTicks(io) catch t0;
        self.cpu_x100.store(computeCpuPercentX100(t0, t1), .release);
        return self;
    }

    pub fn start(self: *HealthSampler) !void {
        if (self.thread != null) return;
        self.stop_flag.store(false, .release);
        self.thread = try std.Thread.spawn(.{}, samplerLoop, .{self});
    }

    pub fn deinit(self: *HealthSampler) void {
        self.stop_flag.store(true, .release);
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
    }

    fn samplerLoop(self: *HealthSampler) void {
        var prev = os_impl.readCpuTicks(self.io) catch CpuTicks{ .active = 0, .total = 0 };
        while (!self.stop_flag.load(.acquire)) {
            var slept: u32 = 0;
            while (slept < 1000 and !self.stop_flag.load(.acquire)) : (slept += 100) {
                stdx.time.sleepMs(self.io, 100);
            }
            if (self.stop_flag.load(.acquire)) break;

            const curr = os_impl.readCpuTicks(self.io) catch prev;
            const pct = computeCpuPercentX100(prev, curr);
            self.cpu_x100.store(pct, .release);
            prev = curr;
        }
    }

    pub fn snapshot(
        self: *const HealthSampler,
        arena: std.mem.Allocator,
        node_id: []const u8,
        labels: []const proto.rpc.LabelKV,
        capabilities: proto.rpc.Capabilities,
    ) !proto.rpc.HealthResponse {
        const os_snap = try os_impl.collectSnapshot(self.io, arena);
        const cpu_x100 = self.cpu_x100.load(.acquire);
        const cpu_pct: f64 = @as(f64, @floatFromInt(cpu_x100)) / 100.0;

        return .{
            .node_id = node_id,
            .hostname = os_snap.hostname,
            .agent_version = proto.agent_version,
            .os = @tagName(builtin.os.tag),
            .arch = @tagName(builtin.cpu.arch),
            .labels = labels,
            .capabilities = capabilities,
            .uptime_sec = os_snap.uptime_sec,
            .cpu_percent_x100 = cpu_x100,
            .cpu_percent = cpu_pct,
            .mem_used_bytes = os_snap.mem_used_bytes,
            .mem_total_bytes = os_snap.mem_total_bytes,
            .disks = os_snap.disks,
        };
    }
};

test {
    _ = os_impl;
}

test "computeCpuPercentX100 handles zero delta and normal ratios" {
    try std.testing.expectEqual(@as(u32, 0), computeCpuPercentX100(.{ .active = 10, .total = 100 }, .{ .active = 10, .total = 100 }));
    try std.testing.expectEqual(@as(u32, 2500), computeCpuPercentX100(.{ .active = 100, .total = 400 }, .{ .active = 200, .total = 800 }));
}

test "native HealthSampler collects valid telemetry" {
    var arena_impl: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();
    const io = std.testing.io;

    var sampler = HealthSampler.init(io);
    try sampler.start();
    defer sampler.deinit();

    const labels = [_]proto.rpc.LabelKV{.{ .key = "role", .value = "test" }};
    const resp = try sampler.snapshot(arena, "test-node", &labels, .{});

    try std.testing.expect(resp.hostname.len > 0);
    try std.testing.expect(resp.mem_total_bytes > 0);
    try std.testing.expect(resp.mem_used_bytes > 0);
    try std.testing.expect(resp.mem_used_bytes <= resp.mem_total_bytes);
    try std.testing.expect(resp.disks.len >= 1);
    try std.testing.expect(resp.disks[0].total_bytes > 0);
}
