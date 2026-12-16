# Tower & Beacon

**Tower & Beacon** is a zero-dependency remote node management system written in Zig. **`beacond`** runs on managed hosts (macOS, Linux, Windows) to serve health telemetry, streaming command execution, Linux Docker container control, and signed self-updates, while **`tower`** is the controller CLI that fans out Ed25519-signed RPCs across nodes.

## Build

```sh
./scripts/install-zig.sh   # Bootstrap pinned Zig 0.17.1 into ./.zig/zig
./.zig/zig build           # Native binaries -> zig-out/bin/{beacond,tower}
./.zig/zig build release   # Stripped ReleaseSafe matrix -> zig-out/release/
./.zig/zig build check     # Fast no-emit semantic check
./.zig/zig build test      # Unit and integration tests
```

`zig build release` builds for `aarch64-macos`, `x86_64-windows`, `x86_64-linux-musl`, and `aarch64-linux-musl`. Supported build options: `-Dagent_version=<semver>` (default `"0.1.0"`), `-Drelease_pubkey=<64-hex>` (Ed25519 public key compiled into `beacond` for self-updates), and standard `-Doptimize=<mode>`.

## Quickstart (Zero Config Files)

Both binaries work locally with **no config files**:

```sh
./zig-out/bin/tower keygen
./zig-out/bin/beacond -k ~/.config/beacon/controller.pub
```

In a second terminal:

```sh
./zig-out/bin/tower health -t 127.0.0.1
```

`beacond` defaults to your local hostname as `node_id` and listens on `127.0.0.1:9470`, and `tower health -t 127.0.0.1` automatically targets the local hostname over loopback using `~/.config/beacon/controller.key`.

### Saved Configs (Optional)

When you want persistent settings or a multi-node fleet, generate minimal `.zon` files with `beacond init` and `tower node`:

```sh
beacond init                                         # Writes ~/.config/beacon/beacond.zon using controller.pub
beacond                                              # Auto-loads ./beacond.zon or ~/.config/beacon/beacond.zon

tower node add ubuntu-1 100.64.0.10 -l role=server,os=linux
tower node ls
tower health
```

## Configuration

Starter ZON templates live in [`configs/beacond.example.zon`](configs/beacond.example.zon) and [`configs/inventory.example.zon`](configs/inventory.example.zon). When `-c`/`--config` or `-i`/`--inventory` is omitted, each binary checks `./<file>` first, then `<config_dir>/<file>`, where `<config_dir>` is `$XDG_CONFIG_HOME/beacon` or `~/.config/beacon` on Unix/macOS, and `%APPDATA%\beacon` on Windows.

### `beacond.zon`

A minimal `beacond.zon` is just one required field (`.keys`):

```zon
.{
    .keys = .{ "<64-hex-pubkey-or-path-to.pub>" },
}
```

Optional fields:
- `node_id`: `1`–`64` byte node ID (default: local hostname at runtime).
- `listen`: Bind address `<host[:port]>` (default `"127.0.0.1:9470"`). Wildcard binds (`0.0.0.0`, `::`, `::0`, `:9470`, `*`, etc.) fail closed unless `allow_any_listen = true`.
- `allow_any_listen`: Set `true` to allow wildcard binds (default `false`).
- `labels`: List of `"key=value"` strings returned by `health` and matched by `--selector`.
- `allow_exec` / `allow_containers` / `allow_update`: Booleans (defaults: `false`, `false`, `true`).
- `exec_allowlist`: Empty allows any executable when `allow_exec = true`. When non-empty, `argv[0]` must match verbatim (and must be an absolute path if `--cwd` is provided).
- `docker_socket`: Linux Docker Engine Unix socket (default `"/var/run/docker.sock"`).

### `inventory.zon`

```zon
.{
    .nodes = .{
        .{ .id = "mac-local", .host = "127.0.0.1", .labels = .{ "role=workstation", "os=macos" } },
        .{ .id = "ubuntu-1", .host = "100.64.0.10", .labels = .{ "role=server", "os=linux" } },
    },
}
```

- `nodes`: List of `.{ .id, .host = "<host[:port]>", .port, .labels = .{ "k=v" } }`. When `.host` is omitted, `.id` is used as the hostname; default port is `9470`.
- `key`: Optional path to `controller.key` (default `null`, falling back to `<config_dir>/controller.key`).
- `timeout_ms`: Per-node connect and unary RPC timeout in ms (default `5000`).

## Running `beacond`

```sh
beacond [options]
beacond init [options]
```

Every setting in `beacond.zon` can also be passed (or overridden) on the CLI:

- `-c, --config <path>`: Explicit path to `beacond.zon` (supports `~/`).
- `-k, --key <hex|path>`: Authorized controller pubkey hex or `.pub` file path (repeatable).
- `-n, --node-id <id>`: Override `node_id` (default: local hostname).
- `-L, --listen <host[:port]>`: Override listen address (default `127.0.0.1:9470`).
- `--allow-any-listen`: Allow binding `0.0.0.0` / `::` wildcard addresses.
- `-l, --label <k=v,...>`: Attach label(s) (repeatable).
- `--allow-exec` / `--exec-allow <cmd>`: Enable `exec.run` and optionally restrict `argv[0]` (repeatable).
- `--allow-containers` / `--docker-socket <path>`: Enable Linux Docker RPCs / custom socket path.
- `--no-update`: Disable `agent.update` RPCs.
- `--max-requests <N>` / `--no-exit-on-update`: Exit after `N` connections / swap binary without exiting.

Run `beacond init` with the same flags (plus `-o/--out <path>` and `-f/--force`) to write a compact `beacond.zon` directly from the CLI.

- **Network:** RPCs are Ed25519-authenticated, not TLS-encrypted. Bind `beacond` to loopback or a private encrypted overlay (e.g., Tailscale or WireGuard).
- **Supervision:** Run under `systemd`, `launchd`, or a Windows Service manager configured to restart on exit. On POSIX, `SIGINT`/`SIGTERM` drain active RPCs cleanly; after a successful self-update, `beacond` drains and exits `0` so the supervisor starts the new binary (unless `--no-exit-on-update` is set).

## Using `tower`

Node commands (`health`, `exec`, `containers`, `update`) share:
- `-i, --inventory <path>` and `-k, --key <path>`
- `-t, --target <node|id@host|all>` (default `all` when using an inventory; supports ad-hoc `<id>@<host[:port]>` or direct IP/loopback addresses such as `-t 127.0.0.1` without an inventory)
- `-H, --host <host[:port]>` (connect directly without an inventory; combine with `-t <node_id>` if the remote `node_id` differs from the host/local hostname)
- `-l, --selector <k=v,...>` (AND label filter) and `--json`

Run `tower <command> --help` for full option details.

### `keygen`

Generates an Ed25519 keypair (`0600` `<prefix>.key`, `0644` `<prefix>.pub`; never commit `.key` files):

```sh
tower keygen [-o|--out <dir>] [-p|--prefix <name>] [-f|--force]   # Defaults: <config_dir>, prefix "controller"
```

### `node` *(alias: `nodes`)*

Manages saved nodes in `inventory.zon` (`./inventory.zon` if present, otherwise `<config_dir>/inventory.zon`):

```sh
tower node add <id> [host[:port]] [-l k=v,...] [-f|--force]
tower node ls [--json]
tower node rm <id>
```

### `health`

Queries OS/arch, CPU, memory, disk, uptime, and RTT across selected nodes concurrently; exits `1` if any node fails:

```sh
tower health [-t ubuntu-1 | -t mac@127.0.0.1 | -l role=server,os=linux] [--json]
```

### `exec`

Runs a command directly (no shell) on nodes with `allow_exec = true`. Separate command arguments with `--`:

```sh
tower exec -t ubuntu-1 --cwd /var/log --timeout 30 -- /bin/ls -la
tower exec -l role=server --json -- /usr/bin/uptime
```

`--timeout <sec>` (`0`–`86400`; `0` disables) kills the remote process tree (Unix process group / Windows Job Object). Single-node mode streams raw `stdout`/`stderr` and mirrors the remote exit code (`124` on timeout); multi-node mode prefixes lines with `[node_id]` and exits `1` if any node fails or exits non-zero (`--json` buffers up to `4 MiB` per stream per node).

### `containers` *(Linux only; returns `ERR_UNSUPPORTED` elsewhere)*

Manages Docker containers when `allow_containers = true`:

```sh
tower containers ps -l os=linux [-a|--all] [--json]               # Alias: list
tower containers restart -t ubuntu-1 [--timeout <0..300>] nginx   # Also: start, stop
tower containers logs -t ubuntu-1 [--tail <N|all>] [-f|--follow] [--timestamps] nginx
```

`logs` requires a single target node and defaults to `--tail 100` (max `100000`).

### `release sign` & `update` (Signed Self-Updates)

1. **Bootstrap trust root:** Generate a separate release keypair (`tower keygen -p release -o ./release-keys`) and deploy `beacond` built with `-Drelease_pubkey=<64-hex>` and `allow_update = true`.
2. **Build & sign a release:** Compile the new version with the same `-Drelease_pubkey` and generate `manifest.json` + `manifest.json.sig`:
   ```sh
   ./.zig/zig build release -Dagent_version=0.2.0 -Drelease_pubkey=<64-hex>
   ./zig-out/bin/tower release sign -d zig-out/release -v 0.2.0 -u https://releases.example.com/beacon/0.2.0 -k ./release-keys/release.key
   ```
   Optional flags: `-o/--out <dir>` (default `--dir`), repeatable `--target <name=file>` to override canonical target scanning.
3. **Host & roll out:** Upload the binaries, `manifest.json`, and `manifest.json.sig` to `--base-url`, then update nodes:
   ```sh
   tower update -t ubuntu-1 -m https://releases.example.com/beacon/0.2.0/manifest.json [--sig-url <url>] [--force] [--timeout <1..3600>] [--json]
   ```
   `--sig-url` defaults to `<manifest-url>.sig` (before any query string), `--force` allows same-version or downgrade updates, and `--timeout` defaults to `120` s. Each node verifies the `beacon-manifest-v1\n` Ed25519 signature over the raw `manifest.json` bytes before parsing JSON, enforces SemVer upgrade rules, checks streaming SHA-256 and byte size, and atomically swaps the binary (with `.exe.old` rollback and startup cleanup on Windows).

## Security & Limits

- **Framing & Auth:** 12-byte big-endian `"BC"` v1 frames (`4 MiB` cap); Ed25519 request signatures (`beacon-v1\n`) bound to `target_node_id`, timestamp, nonce, method, and `params_json` SHA-256.
- **Replay & Concurrency:** ±30 s clock-skew tolerance, 4096-entry / 60 s monotonic nonce cache, and 32 concurrent RPCs per `beacond` (`ERR_BUSY` when saturated).
- **Update Bounds:** Release public key is strictly compiled in via `-Drelease_pubkey` (never overridable in `beacond.zon`), with `256 KiB` manifest and `64 MiB` binary caps.
