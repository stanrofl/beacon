# AGENTS.md

Project rules for **Tower & Beacon** (`tower` controller CLI + `beacond` agent daemon). Always verify files, symbols, and build results locally before relying on them.

---

## 1. Toolchain & Source of Truth
- **Use the Pinned Compiler Only:** Always invoke the repository's pinned Zig toolchain (`./.zig/zig`, Zig `0.17.1`, bootstrapped via `scripts/install-zig.sh`) rather than a global system `zig`. Check `./.zig/zig version` when verifying the environment.
- **Never Guess Stdlib APIs from Memory:** Zig's standard library changed significantly in `0.17`. Inspect exact APIs in `.zig/lib/std/` before calling unfamiliar functions.
- **Use ZLS / MCP for Type Resolution:** Prefer hover, definition, and references via ZLS over plain-text search when tracing types through `comptime` or imports.

### Zig `0.17.1` Banned Legacy Patterns & Known Quirks
- **Removed syntax/builtins:** `@cImport` (write pure-Zig `extern` declarations), array repetition `**` (use `@splat`), `errdefer |err|`, `void{}` (use `{}`), `std.mem.indexOf` (use `std.mem.find` / `std.mem.findScalar`).
- **`OptimizeMode` literals:** Use lowercase `.debug`, `.safe`, `.fast`, `.small` in `build.zig` (not `.ReleaseSafe`).
- **Untrusted wire enums:** Decode with explicit `switch`, never unchecked `@fromBackingInt`.
- **TCP connects (`std.Io.Threaded`):** `netConnectIpPosix` panics if `ConnectOptions.timeout != .none`. Always connect via `stdx.net.connect` (which passes `.timeout = .none` and configures `SO_RCVTIMEO` / `SO_SNDTIMEO`).
- **Entry points & test I/O:** Executables use `pub fn main(init: std.process.Init) !void` (`init.io`, `init.gpa`, `init.arena`, `init.minimal.args`, `init.environ_map`); tests use `std.testing.io` and `std.testing.allocator`.

---

## 2. Architecture, Dependencies & Stdlib Insulation
- **Zero External Zig Dependencies:** Keep `build.zig.zon` at `.dependencies = .{}`. Do not add third-party packages or C libraries.
- **Static Cross-Compilation Contract:** All 4 release targets (`aarch64-macos`, `x86_64-windows`, `x86_64-linux-musl`, `aarch64-linux-musl`) build stripped `.safe` (`ReleaseSafe`) binaries via `./.zig/zig build release`.
  - Link `libc` (`link_libc = true`) **only** when `os.tag == .macos`.
  - Keep Linux `musl` and Windows `link_libc = false` with pure-Zig `extern` OS bindings.
- **Module DAG & Scope Boundaries:**
  - `src/stdx/` — Thin adapter isolating `std.Io`, time, hex, filesystem, and TCP/timeout shims. Route volatile `std` surfaces here.
  - `src/proto/` — 12-byte big-endian binary framing (`"BC"`, v1, `4 MiB` cap), Ed25519 request signing/verification + `[4096]NonceEntry` replay cache, JSON RPC envelopes, and raw binary `StreamChunk` payloads.
  - `src/platform/` — OS health telemetry (macOS/Linux/Windows), streaming `exec` with process-tree teardown (`pgid = 0` on Unix, Job Objects on Windows), and **Linux-only** Docker Engine Unix-socket client (`containers.*` must return `ERR_UNSUPPORTED` on non-Linux).
  - `src/updater/` — Shared signed release manifest verification, streaming SHA-256 staging, and atomic self-swap (`.exe` -> `.exe.old` rename + rollback on Windows).
  - `src/beacond/` & `src/tower/` — `.zon`-configured daemon (`std.zon.parse`) and controller CLI.

---

## 3. Non-Negotiable Security Invariants
- **Fail-Closed Configuration:** `beacond.zon` must reject empty controller lists, invalid/all-zero placeholder keys, and wildcard binds (`0.0.0.0` / `::`) unless `allow_any_listen = true`.
- **Authenticated, Non-Replayable RPCs:** Every request is Ed25519-signed (`beacon-v1\n`) bound to `target_node_id`, checked for timestamp skew, and deduplicated via `NonceCache`.
- **Compiled-In Update Trust Root:** `agent.update` verifies detached Ed25519 manifest signatures (`beacon-manifest-v1\n`) only against `-Drelease_pubkey` compiled into `beacond` (never overridable in `beacond.zon`).
  - **Always verify the signature over the exact raw `manifest.json` bytes before calling `std.json.parseFromSliceLeaky`.**
  - Enforce SemVer downgrade protection (unless `force = true`) and streaming SHA-256 verification before atomic swap.
- **No Committed Secrets or Test Keys:** Never commit `.key` files, test credentials, or active release keys.

---

## 4. Memory, Capabilities & Bounded Resources
- **Explicit Capabilities Only:** Pass `std.Io` and allocators explicitly down the call stack; never hide allocations or blocking I/O behind globals.
- **Per-Unit Arenas:** Use an `ArenaAllocator` scoped per RPC / worker / loop iteration (reset with `.retain_capacity` in streaming loops) instead of scattering fine-grained allocations.
- **Bound Everything:** Enforce explicit finite caps on frames (`4 MiB`), replay entries (`4096`), concurrent RPCs (`32`), manifests (`256 KiB`), update binaries (`64 MiB`), URLs (`2048 B`), and process/container timeouts.
- **Musl Worker Stack Discipline:** Linux musl worker threads default to `128 KiB` stacks. Allocate large buffers (`std.Io.Dir.max_path_bytes`, HTTP redirect/transfer/chunk buffers) on the per-RPC arena, never on the stack.
- **Immediate Cleanup Pairing:** Pair every fallible allocation, fd, file, or lock acquisition with `defer` or `errdefer` on the immediately following line.

---

## 5. Safety, Naming & Error Discipline
- **Assume `.safe` (`ReleaseSafe`) in Production:** Write dense `std.debug.assert` checks for preconditions, postconditions, and ABI struct sizes (such as Windows Job Object structs).
- **No Silent Escape Hatches:**
  - Never use `catch unreachable` where runtime failure is possible, `undefined` where zero/explicit initialization works, or unchecked `@ptrCast` / `@alignCast`.
  - Empty `catch {}` is permitted **only** for best-effort cleanup/teardown (`file.sync`, deleting temp/`.old` files, writing to an already-closing socket) — never to swallow auth, crypto, config, or state errors.
- **Explicit Error Sets on Public Boundaries:** Public APIs in `proto`, `updater`, and `stdx` should return explicit, switchable error sets; internal helpers may use inferred error sets.
- **Explicit Widths & Units:** Include units in identifier names (`_ms`, `_sec`, `_bytes`, `_x100`). Use fixed-width integers (`u8`, `u16`, `u32`, `u64`, `i64`) on wire formats and disk configs; reserve `usize` for in-memory indexing.
- **Separate I/O from Pure Logic & Quarantine `comptime`:** Keep domain parsing, validation, and cryptographic verification in pure stateless helpers; keep heavy `comptime` out of request handlers.

---

## 6. Testing Standards
- **Colocate Tests & Detect Leaks:** Put `test "..."` blocks alongside the functions they verify, using `std.testing.allocator` and `std.testing.io`.
- **Keep `zig build test` Offline & Sandbox-Safe:** Never dial `127.0.0.1` TCP inside unit tests (blocked by macOS Seatbelt). Use `AF_UNIX` `socketpair` (always setting `FD_CLOEXEC` so child processes cannot inherit peer fds!) and `std.Io.Reader.fixed` / mock payloads instead. Keep live loopback CLI E2E checks in separate scripts.
- **OOM & Adversarial Inputs:** For new wire/manifest parsers, decoders, or state machines, add adversarial/malformed-input tests and `std.testing.checkAllAllocationFailures` coverage where applicable.

---

## 7. Mandatory Definition of Done
Use the fast no-emit semantic check during iterative edits:
```sh
./.zig/zig build check
```
Before finishing any change, verify the full test suite and all 4 cross-compiled `.safe` targets pass cleanly with no stray artifacts:
```sh
./.zig/zig build check && ./.zig/zig build test && ./.zig/zig build release
git status --short
```
