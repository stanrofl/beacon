const std = @import("std");

const Modules = struct {
    stdx: *std.Build.Module,
    proto: *std.Build.Module,
    platform: *std.Build.Module,
    updater: *std.Build.Module,
};

const ReleaseTarget = struct {
    query: std.Target.Query,
    suffix: []const u8,
};

const release_targets = [_]ReleaseTarget{
    .{
        .query = .{ .cpu_arch = .aarch64, .os_tag = .macos },
        .suffix = "aarch64-macos",
    },
    .{
        .query = .{ .cpu_arch = .x86_64, .os_tag = .windows },
        .suffix = "x86_64-windows",
    },
    .{
        .query = .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .musl },
        .suffix = "x86_64-linux-musl",
    },
    .{
        .query = .{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .musl },
        .suffix = "aarch64-linux-musl",
    },
};

fn createModules(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    strip: ?bool,
    build_opts_mod: *std.Build.Module,
) Modules {
    const link_libc: ?bool = if (target.result.os.tag == .macos) true else null;

    const stdx_mod = b.createModule(.{
        .root_source_file = b.path("src/stdx/stdx.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .link_libc = link_libc,
    });

    const proto_mod = b.createModule(.{
        .root_source_file = b.path("src/proto/proto.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .link_libc = link_libc,
        .imports = &.{
            .{ .name = "build_options", .module = build_opts_mod },
            .{ .name = "stdx", .module = stdx_mod },
        },
    });

    const platform_mod = b.createModule(.{
        .root_source_file = b.path("src/platform/platform.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .link_libc = link_libc,
        .imports = &.{
            .{ .name = "stdx", .module = stdx_mod },
            .{ .name = "proto", .module = proto_mod },
        },
    });

    const updater_mod = b.createModule(.{
        .root_source_file = b.path("src/updater/updater.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .link_libc = link_libc,
        .imports = &.{
            .{ .name = "build_options", .module = build_opts_mod },
            .{ .name = "stdx", .module = stdx_mod },
            .{ .name = "proto", .module = proto_mod },
        },
    });

    return .{
        .stdx = stdx_mod,
        .proto = proto_mod,
        .platform = platform_mod,
        .updater = updater_mod,
    };
}

fn createBeacondExe(
    b: *std.Build,
    name: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    strip: ?bool,
    mods: Modules,
) *std.Build.Step.Compile {
    const link_libc: ?bool = if (target.result.os.tag == .macos) true else null;
    return b.addExecutable(.{
        .name = name,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/beacond/main.zig"),
            .target = target,
            .optimize = optimize,
            .strip = strip,
            .link_libc = link_libc,
            .imports = &.{
                .{ .name = "stdx", .module = mods.stdx },
                .{ .name = "proto", .module = mods.proto },
                .{ .name = "platform", .module = mods.platform },
                .{ .name = "updater", .module = mods.updater },
            },
        }),
    });
}

fn createTowerExe(
    b: *std.Build,
    name: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    strip: ?bool,
    mods: Modules,
) *std.Build.Step.Compile {
    const link_libc: ?bool = if (target.result.os.tag == .macos) true else null;
    return b.addExecutable(.{
        .name = name,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tower/main.zig"),
            .target = target,
            .optimize = optimize,
            .strip = strip,
            .link_libc = link_libc,
            .imports = &.{
                .{ .name = "stdx", .module = mods.stdx },
                .{ .name = "proto", .module = mods.proto },
                .{ .name = "updater", .module = mods.updater },
            },
        }),
    });
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const release_pubkey = b.option(
        []const u8,
        "release_pubkey",
        "64-char lowercase hex Ed25519 release public key compiled into beacond for agent.update",
    ) orelse "";
    const agent_version = b.option(
        []const u8,
        "agent_version",
        "Semantic version compiled into beacond and tower",
    ) orelse "0.1.0";

    const build_opts = b.addOptions();
    build_opts.addOption([]const u8, "release_pubkey", release_pubkey);
    build_opts.addOption([]const u8, "agent_version", agent_version);
    const build_opts_mod = build_opts.createModule();

    const mods = createModules(b, target, optimize, null, build_opts_mod);
    const beacond = createBeacondExe(b, "beacond", target, optimize, null, mods);
    const tower = createTowerExe(b, "tower", target, optimize, null, mods);

    b.installArtifact(beacond);
    b.installArtifact(tower);

    // 4-target ReleaseSafe matrix: zig build release
    const release_step = b.step("release", "Build ReleaseSafe binaries for all 4 release targets");
    for (release_targets) |rt| {
        const resolved = b.resolveTargetQuery(rt.query);
        const rt_mods = createModules(b, resolved, .safe, true, build_opts_mod);

        const beacond_name = b.fmt("beacond-{s}", .{rt.suffix});
        const tower_name = b.fmt("tower-{s}", .{rt.suffix});

        const rt_beacond = createBeacondExe(b, beacond_name, resolved, .safe, true, rt_mods);
        const rt_tower = createTowerExe(b, tower_name, resolved, .safe, true, rt_mods);

        const install_beacond = b.addInstallArtifact(rt_beacond, .{
            .dest_dir = .{ .override = .{ .custom = "release" } },
        });
        const install_tower = b.addInstallArtifact(rt_tower, .{
            .dest_dir = .{ .override = .{ .custom = "release" } },
        });

        release_step.dependOn(&install_beacond.step);
        release_step.dependOn(&install_tower.step);
    }

    // Unit + integration tests: zig build test
    const test_step = b.step("test", "Run unit and loopback integration tests");
    const test_modules = [_]*std.Build.Module{
        mods.stdx,
        mods.proto,
        mods.platform,
        mods.updater,
        beacond.root_module,
        tower.root_module,
    };

    for (test_modules) |t_mod| {
        const unit_tests = b.addTest(.{ .root_module = t_mod });
        const run_tests = b.addRunArtifact(unit_tests);
        test_step.dependOn(&run_tests.step);
    }

    // Fast no-emit semantic check: zig build check
    const check_step = b.step("check", "Run fast no-emit semantic checks for beacond, tower, and tests");
    const beacond_check = createBeacondExe(b, "beacond-check", target, optimize, null, mods);
    const tower_check = createTowerExe(b, "tower-check", target, optimize, null, mods);
    check_step.dependOn(&beacond_check.step);
    check_step.dependOn(&tower_check.step);
    for (test_modules) |t_mod| {
        const test_check = b.addTest(.{ .root_module = t_mod });
        check_step.dependOn(&test_check.step);
    }
}
