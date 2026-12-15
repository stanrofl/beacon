# Tower & Beacon

**Tower & Beacon** is a zero-dependency remote node management system written in Zig. **`beacond`** runs on managed hosts (macOS, Linux, Windows) to serve health telemetry, streaming command execution, Linux Docker container control, and signed self-updates, while **`tower`** is the controller CLI that fans out Ed25519-signed RPCs across an inventory.

## Build

```sh
./scripts/install-zig.sh   # Bootstrap pinned Zig 0.17.1 into ./.zig/zig
./.zig/zig build           # Native binaries -> zig-out/bin/{beacond,tower}
./.zig/zig build release   # Stripped ReleaseSafe matrix -> zig-out/release/
./.zig/zig build check     # Fast no-emit semantic check
./.zig/zig build test      # Unit and integration tests
```

`zig build release` builds for `aarch64-macos`, `x86_64-windows`, `x86_64-linux-musl`, and `aarch64-linux-musl`. Supported build options: `-Dagent_version=<semver>` (default `"0.1.0"`), `-Drelease_pubkey=<64-hex>` (Ed25519 public key compiled into `beacond` for self-updates), and standard `-Doptimize=<mode>`.

## Quickstart

```sh
./zig-out/bin/tower keygen                     # Prints 64-hex pubkey_hex
cp configs/beacond.example.zon beacond.zon     # Set node_id = "mac-local" & paste pubkey_hex
./zig-out/bin/beacond -c beacond.zon
```

In a second terminal:

```sh
cp configs/inventory.example.zon inventory.zon
./zig-out/bin/tower health -t mac-local
```

## Configuration

Starter ZON templates live in [`configs/beacond.example.zon`](configs/beacond.example.zon) and [`configs/inventory.example.zon`](configs/inventory.example.zon).

### `beacond.zon`

- `node_id` *(required)*: Unique 1–64 byte ID; must match `inventory.zon`.
- `listen_host` / `listen_port` / `allow_any_listen`: Defaults to `"127.0.0.1"` and `9470`. Wildcard binds (`0.0.0.0`, `::`, `::0`, `*`, etc.) fail closed unless `allow_any_listen = true`.
- `authorized_controllers` *(required)*: List of 64-char hex Ed25519 public keys. Empty lists and all-zero placeholders are rejected on startup.
- `capabilities`: `{ .allow_exec = false, .allow_containers = false, .allow_update = true }`.
- `exec_allowlist`: Empty allows any executable when `allow_exec = true`. When non-empty, `argv[0]` must match verbatim (and must be an absolute path if `--cwd` is provided).
- `docker_socket_path`: Linux Docker Engine Unix socket (default `"/var/run/docker.sock"`).
- `labels`: List of `.{ .key = "...", .value = "..." }` pairs returned by `health` and matched by `--selector`.

### `inventory.zon` & Default Paths

- `nodes` *(required)*: List of `.{ .node_id, .host, .port = 9470, .labels = .{} }`.
- `controller_key_path`: Optional path to `controller.key` (default `null`).
- `timeout_ms`: Per-node connect and unary RPC timeout in ms (default `5000`).

When `-i`/`--inventory` is omitted, `tower` checks `./inventory.zon`, then `<config_dir>/inventory.zon`. When `-k`/`--key` is omitted, it uses `controller_key_path`, then `<config_dir>/controller.key`, where `<config_dir>` is `$XDG_CONFIG_HOME/beacon` or `~/.config/beacon` on Unix/macOS, and `%APPDATA%\beacon` on Windows.

## Running `beacond`

```sh
beacond [-c|--config <path>] [--max-requests <N>] [--no-exit-on-update] [-v|--version] [-h|--help]
```

Defaults to `./beacond.zon`. `--max-requests <N>` exits cleanly after `N` connections.

- **Network:** RPCs are Ed25519-authenticated, not TLS-encrypted. Bind `beacond` to loopback or a private encrypted overlay (e.g., Tailscale or WireGuard).
- **Supervision:** Run under `systemd`, `launchd`, or a Windows Service manager configured to restart on exit. On POSIX, `SIGINT`/`SIGTERM` drain active RPCs cleanly; after a successful self-update, `beacond` drains and exits `0` so the supervisor starts the new binary (unless `--no-exit-on-update` is set).

## Using `tower`

Node commands (`health`, `exec`, `containers`, `update`) share `-i/--inventory <path>`, `-k/--key <path>`, `-t/--target <node|all>` (default `all`), `-l/--selector <k=v,...>` (AND label filter), and `--json`. Run `tower <command> --help` for full option details.

### `keygen`

Generates an Ed25519 keypair (`0600` `<prefix>.key`, `0644` `<prefix>.pub`; never commit `.key` files):

```sh
tower keygen [-o|--out <dir>] [-p|--prefix <name>] [-f|--force]   # Defaults: <config_dir>, prefix "controller"
```

### `health`

Queries OS/arch, CPU, memory, disk, uptime, and RTT across selected nodes concurrently; exits `1` if any node fails:

```sh
tower health [-t ubuntu-1 | -l role=server,os=linux] [--json]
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
