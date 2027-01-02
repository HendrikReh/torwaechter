# Torwächter Developer Guide

This guide covers repository structure, architecture, build configuration, extension points, and engineering invariants for developing Torwächter. For a concise end-to-end traffic narrative, see [ARCHITECTURE.md](../ARCHITECTURE.md).

---

## Repository Layout

| Path | Responsibility |
|---|---|
| `src/main.rs` | Clap CLI definition (`record`, `list`, `stats`, `audit`, `compare`, `export`, `import`, `plugin`, `delete`, `sockets`) and entry point |
| `src/proc.rs` | macOS `libproc` FFI (`std::ffi` only) single source of truth for loopback socket-owner attribution (`ClientInfo { app, process, pid }`) and privilege-free direct-socket bypass scanning (`torwaechter sockets`) |
| `src/stats.rs` | Full-session SQLCipher aggregation (`torwaechter stats`) for directional host bytes, categories, apps, and timeline buckets |
| `src/proxy.rs` | Loopback TCP listener (`127.0.0.1`), HTTP/1.1 & HTTP/2 Hyper service, `CONNECT` routing, 4096-connection semaphore (held across upgrades), HTTP/1 header & HTTP/2 keep-alive timeouts, `--live-progress` JSON (`inflight` + `lost`), graceful shutdown, and `SIGUSR1` settle wiring |
| `src/tunnel.rs` | Opaque `CONNECT` bidirectional relay, setup stage tracking (`interrupted_at`), per-side error classification (`tunnel_failure`), and bounded post-reset cleanup (250 ms / 64 KiB) |
| `src/tls.rs` | Ephemeral 24-hour session CA (`--ca-out`) and self-signed non-CA leaf (`--leaf-out`) generation, memory-only signing keys, upstream root verification (`--upstream-ca`), and TLS failure/progress classification |
| `src/settle.rs` | Tracking active selective tunnels (`--tunnel-without-user-agent`) and 1-second quiet detection for `--settle-ms` / `SIGUSR1` |
| `src/policy.rs` | Profiles (`metadata`, `audit`, `developer`, `custom`), opt-in `--redaction` (off by default), numeric LLM token-counter safeguard, configurable `--max-body-kb` (default 2048 KiB), bounded `gzip`/`deflate`/`br`/`zstd` decoding, and JSON shaping |
| `src/stream.rs` | Streaming body observer, Anthropic/OpenAI SSE event & token/tool summarization, WebSocket frame summaries, and protobuf gRPC envelope field-name extraction (`--grpc-schema`) |
| `src/store.rs` | SQLCipher database management, macOS Keychain key retrieval (`org.torwaechter.recorder`) / `TORWAECHTER_PASSPHRASE`, race-free `O_NOFOLLOW`/`fchmod` `0600` tightening on existing DBs and sidecars, FTS5 full-text indexing, retention pruning, and batched writes |
| `src/payload.rs` | Independent AES-GCM envelope encryption for structured bodies exceeding 16 KiB |
| `src/filter.rs` | Conjunction filter parser (`and`), numeric unit conversion (`ms`, `s`, `KB`, `MB`), FTS5 phrase extraction, and in-memory predicate matching |
| `src/analysis.rs` | Offline rule matcher (`src/rules.json` + `--rules`), 78-field baseline comparison (`src/sift-fields.txt`), and aggregate audit metrics (`coverage`, `tls_failures`, `peer_closures`, `tunnel_resets`) |
| `src/reports.rs` | Session `compare`, sanitized exports (`json`, `jsonl`, `har`, `csv`, `html`), encrypted `archive` export/import, and CSV/HTML escaping guards |
| `src/plugin.rs` | Sandboxed `wasmi` WebAssembly runner (`analyze(i32, i64, i64, i32) -> i32`, 4 MiB memory cap, no host imports, fuel limit) |
| `Sources/Torwaechter/` | Native SwiftUI inspector & visualizer (`App.swift`, `AboutView.swift`, `HelpComponents.swift`, `ExchangeModels.swift`, `ReportModels.swift`, `Engine.swift`, `Recorder.swift`, `VisualizeView.swift`, `DetailInspector.swift`, `CompareView.swift`, `ScopedLauncher.swift`, `ScopedTerminal.swift`, `DirectSocketWatcher.swift`, `Monitor.swift`, `Reports.swift`) |
| `Sources/FlowPolicy/` | Pure Swift binary identity matching logic (`Scope.swift`: signing ID, build hash, UID) |
| `Sources/FlowProvider/` | Optional macOS Network Extension transparent proxy provider (`main.swift`) |
| `Packaging/` | Info.plists and entitlements for the host app and system extension |
| `scripts/` | `verify-local.sh`, `package-local.sh`, `embed-provider.sh`, `setup-signing-wizard.sh`, `bench.py`, `validate-session.py` |
| `tests/` | Python loopback CLI integration tests (`record.py`, `reports.py`) and Swift `InspectorTests` |
| `Formula/torwaechter.rb` | Homebrew HEAD formula for the Rust CLI |
| `site/` | Static GitHub Pages website (deployed via `.github/workflows/pages.yml`) |

---

## Core Architecture & Process Boundaries

1. **Single privileged writer & CLI boundary:** The SwiftUI desktop app spawns the Rust `torwaechter` CLI as a child process (`torwaechter-cli` inside the packaged app bundle). Only the Rust CLI touches SQLCipher keys, ephemeral TLS keys, or the database file.
   - `Engine.executable` resolves bundled `Contents/MacOS/torwaechter-cli` first; only `#if DEBUG` non-`.app` builds (`swift run` / `swift test`) fall back to `<repo>/target/debug/torwaechter`.
   - DB-free CLI commands such as `torwaechter sockets` are dispatched before `Store::open` and invoked via `Engine.runCLI` (without `--db`), so 2-second direct-socket polling never triggers Keychain prompts or SQLCipher locks.
   - The macOS Keychain service name in `src/store.rs` (`org.torwaechter.recorder`) is intentionally decoupled from the app's Apple Bundle ID (`de.hendrikreh.torwaechter`) so existing encrypted databases continue unlocking across bundle ID changes.
2. **Bounded streaming inspection:** Hyper streams request and response frames while collecting up to `256 KiB` (`policy::LIMIT`) for policy evaluation (including expanded gzip). Oversized, undecodable, or interrupted streams are labeled (`over-limit`, `decode-failed-or-over-limit`, `unsupported-encoding`, `interrupted`) without stalling forwarding.
3. **Single-writer persistence queue:** Completed exchanges flow through a bounded channel to a single SQLCipher writer thread. If the queue overflows or disconnects, Torwächter reports loss and exits nonzero rather than silently dropping records.
4. **Reset handling in opaque relays (`src/tunnel.rs`):** When either side resets a relay, Torwächter stops forwarding, closes the write half (`FIN`) of the surviving socket if not already at EOF, and drains/discards up to `64 KiB` for at most `250 ms` (bounded by the shared shutdown deadline). Discarded bytes are never added to forwarded byte totals, and the primary reset stays recorded as `tunnel-error`.

---

## Local Development Setup

Primary development and release target is **Apple Silicon macOS 15+**.

```sh
export MACOSX_DEPLOYMENT_TARGET=15.0
export CARGO_TARGET_DIR="$PWD/target"

# Build Rust CLI (debug / release)
cargo build --locked
cargo build --release --locked

# Build & run SwiftUI app
swift build
swift run Torwaechter

# Format & lint Rust
cargo fmt --check
cargo clippy --release --locked --all-targets -- -D warnings
```

`Cargo.toml` compiles SQLCipher from bundled sources via CMake; ensure `cmake` and full **Xcode** (not Command Line Tools alone — SwiftUI `@State` macros require Xcode's `libSwiftUIMacros.dylib`) are installed.

`rcgen` is built with the `"zeroize"` feature so both ephemeral leaf and root CA `KeyPair`s are wrapped in `zeroize::Zeroizing` and scrubbed on drop.

---

## Extending Torwächter

### Custom Audit Rules (`--rules`)

Pass a JSON array of rule objects matching the schema in `src/rules.json` (`#[serde(deny_unknown_fields)]`, file size limit 1 MiB):

```json
[
  {
    "label": "Example telemetry beacon",
    "category": "telemetry",
    "host": "metrics.example.test",
    "prefix": "/v1/collect",
    "suffix": "",
    "method": "POST",
    "fields": ["device_id", "tz"],
    "minimum": 2
  }
]
```

- `host` matches case-insensitively against the exchange authority host (rejecting userinfo `@`).
- `prefix` matches on path-segment boundaries unless it ends with `/`.
- `minimum >= 2` produces `"confidence": "high"`; lower thresholds produce `"route-only"`.
- Rules with `"category": "fingerprinting"` automatically compute `additional_fields` and `missing_fields` against `src/sift-fields.txt`.

### Wasm Plugins (`plugin`)

Compile any language to standalone WebAssembly (`wasm32-unknown-unknown`) exporting:

```wat
(func (export "analyze") (param $status i32) (param $req_bytes i64) (param $resp_bytes i64) (param $param_count i32) (result i32))
```

Runtime constraints enforced by `src/plugin.rs`:
- Zero host imports (pure numeric computation only)
- Maximum 1 memory instance capped at 4 MiB, bounded table elements
- Execution fuel budget per invocation (infinite loops trap cleanly)
- Evaluates up to 10,000 most recent records in the target session

---

## Packaging & Distribution

### Local Ad-Hoc App Bundle

```sh
scripts/package-local.sh
```

Builds release Rust and Swift binaries, bundles `torwaechter-cli` inside `Torwaechter.app/Contents/MacOS/`, ad-hoc signs with hardened runtime, verifies `codesign --verify --deep --strict`, and creates `Torwaechter-arm64.zip` + SHA-256 digest under `target/dist/stage-*/`.

### Signed, Extension-Enabled, and Notarized Builds

Run the interactive setup wizard once to store your Developer ID identity, `notarytool` Keychain profile, and Network Extension provisioning profiles (saved outside Git in `~/.config/torwaechter/release.env` and macOS Keychain):

```sh
scripts/setup-signing-wizard.sh
```

Or invoke `scripts/package-local.sh` directly:

```sh
SIGN_IDENTITY="Developer ID Application: ..." \
WITH_EXTENSION=1 \
TEAM_ID="..." \
APP_PROFILE="/path/to/host.provisionprofile" \
FLOW_PROFILE="/path/to/provider.provisionprofile" \
NOTARY_PROFILE="keychain-notary-profile" \
scripts/package-local.sh
```

- `WITH_EXTENSION=1` runs `scripts/embed-provider.sh` to embed `FlowProvider`, substitutes `$(TeamIdentifierPrefix)` and `$(TeamIdentifier)` in `Packaging/FlowInfo.plist`, `Packaging/provider.entitlements`, and `Packaging/host.entitlements`, and signs both the `.systemextension` and host `.app` with Developer ID + hardened runtime.
- `scripts/package-local.sh` also stamps `TorwaechterSourceCommit` (`git rev-parse HEAD`) into `Contents/Info.plist`, which `AboutView` displays as a 12-character commit prefix in problem reports.
- `NOTARY_PROFILE` submits the ZIP via `xcrun notarytool`, staples `Torwaechter.app`, validates stapling, and outputs `Torwaechter-notarized.zip`.

### macOS Network Extension (`FlowProvider`) Packaging & Debugging Notes

Because Torwächter builds and signs with SwiftPM + `codesign` directly (without an Xcode `.xcodeproj`), several macOS `sysextd` / `nesessionmanager` requirements must be satisfied explicitly:

1. **Install in `/Applications/` before activating:** `sysextd` refuses to activate system extensions from `target/dist/` or `.build/`. Copy the signed bundle with `ditto` into `/Applications/Torwaechter.app` first.
2. **`NSSystemExtensionUsageDescription` in both plists:** macOS requires `NSSystemExtensionUsageDescription` inside `Packaging/FlowInfo.plist` (the `.systemextension` bundle itself), not only in `Packaging/AppInfo.plist`.
3. **`NEMachServiceName` must match `com.apple.security.application-groups`:** `FlowInfo.plist` sets `NEMachServiceName` to `$(TeamIdentifierPrefix)de.hendrikreh.torwaechter.flow`, and both `Packaging/provider.entitlements` and `Packaging/host.entitlements` include that same value in `com.apple.security.application-groups`. Without this match, `sysextd` rejects activation with `NetworkExtensionErrorDomain Code=6` (*"extension category returned error"*).
4. **Explicit identity entitlements for `sendProviderMessage` IPC:** Xcode normally injects `com.apple.application-identifier` (`<TEAM_ID>.<bundle-id>`) and `com.apple.developer.team-identifier` (`<TEAM_ID>`) from the provisioning profile. When signing directly with `codesign`, both keys must be present and expanded in `Packaging/host.entitlements` and `Packaging/provider.entitlements`; otherwise `FlowProvider` starts, but `nesessionmanager` rejects **Refresh** IPC (`process ... is not entitled to establish IPC with plugins of type de.hendrikreh.torwaechter`), surfacing as `"No response"`.
5. **Nested helper binaries & UDP/QUIC callbacks:** Apps such as Claude Desktop and Google Chrome open network sockets from helper bundles (`com.anthropic.claudefordesktop.helper`, `com.google.Chrome.helper`, including Chrome's `Google Chrome Helper (Aperitif).app`) rather than the top-level `.app` binary. `Monitor.bundleAndHelperURLs(for:)` recursively walks `Contents/Frameworks`, `Contents/Helpers`, and `Contents/Library/LoginItems` via `contentsOfDirectory` (skipping symlinks without `FileManager.DirectoryEnumerator.skipDescendants()`, which otherwise skips sibling directories like `Versions/` inside `.framework` bundles) to verify and add every signed helper alongside the primary `.app`. On macOS 15+, `FlowProvider` conforms to `NEAppProxyUDPFlowHandling` (`handleNewUDPFlow(_:initialRemoteFlowEndpoint:)`) in addition to overriding `handleNewFlow(_:)` so UDP/QUIC (HTTP/3) and DNS flows capture their `NWEndpoint` destination instead of `"unavailable"`. Because `stopVPNTunnel()` is asynchronous, `Monitor.configure()` waits for `.disconnected` before restarting with updated scopes.
6. **System Extension build version bump:** `sysextd` treats a reinstall with the same `(CFBundleShortVersionString, CFBundleVersion)` as `alreadyActive` and will not replace the running extension binary. `scripts/embed-provider.sh` therefore stamps a monotonic `CFBundleVersion` (`1.<YYYYMMDD>.<utc-seconds>`, overridable via `FLOW_BUNDLE_VERSION`) into the staged `.systemextension/Contents/Info.plist` so clicking **Activate extension** triggers `actionForReplacingExtension` and loads the newly signed `FlowProvider`.
7. **Inspecting live failures on macOS:** Note that `log` is a `zsh` builtin — invoke `/usr/bin/log` explicitly:
   ```sh
   # Verify signed entitlements and extension registration
   codesign -d --entitlements :- /Applications/Torwaechter.app
   codesign -d --entitlements :- /Applications/Torwaechter.app/Contents/Library/SystemExtensions/de.hendrikreh.torwaechter.flow.systemextension
   systemextensionsctl list

   # Inspect sysextd / nesessionmanager validation or IPC rejections
   /usr/bin/log show --last 5m --info --style compact \
     --predicate 'process == "sysextd" OR (process == "nesessionmanager" AND eventMessage CONTAINS[c] "torwaechter")'
   ```

---

## Engineering & Security Invariants

1. **No implicit system mutation:** Never modify Wi-Fi/system proxy settings, macOS trust stores, or launch agents from production code or automated tests.
2. **No secret leakage:** Keep session signing keys strictly in memory. Never print `TORWAECHTER_PASSPHRASE`, `TORWAECHTER_ARCHIVE_KEY`, or unredacted sensitive markers to stdout/stderr or logs.
3. **Honest evidence:** Never synthesize missing HTTP semantics inside opaque tunnels, replay encrypted requests, or hide primary TLS/TCP reset failures.
4. **Task tracking:** Track durable work and blockers in Beads (`bd`) per `AGENTS.md`.
