# Torwächter Testing Guide

This guide explains how to run every automated test suite, benchmark, and manual verification check for Torwächter without modifying system proxy settings, macOS trust stores, or the login Keychain. For baseline measurements on Apple Silicon, see [LOCAL-VALIDATION.md](../LOCAL-VALIDATION.md).

---

## Release Validation Gate

Run the full local release gate on Apple Silicon macOS before shipping or merging:

```sh
scripts/verify-local.sh
```

`scripts/verify-local.sh` sets `MACOSX_DEPLOYMENT_TARGET=15.0` and `CARGO_TARGET_DIR="$PWD/target"` and runs, in order:

1. `cargo fmt --check` — Rust formatting verification
2. `cargo clippy --release --locked --all-targets -- -D warnings` — Strict lint gate
3. `cargo test --release --locked` — Rust unit and storage tests
4. `swift test` — SwiftUI data model, AppKit rendering, and `FlowPolicy` binary scope tests
5. `plutil -lint Packaging/*.plist Packaging/*.entitlements` — Property list & entitlement syntax checks
6. `cargo build --locked --release` — Release CLI build
7. `python3 tests/record.py target/release/torwaechter` — Loopback proxy, TLS, tunnel, drain, settle, and reset integration suite
8. `python3 tests/reports.py target/release/torwaechter` — Compare, sanitized export/import, archive encryption, and Wasm sandbox suite
9. `swift build -c release` — Release SwiftUI app build
10. `git diff --check` — Whitespace and conflict-marker hygiene check

GitHub Actions (`.github/workflows/ci.yml`) runs on `macos-15` for pull requests, pushes to `master`, and manual `workflow_dispatch`. Local Apple Silicon validation is the primary release gate.

---

## Test Suite Breakdown

### 1. Rust Unit & Storage Tests

```sh
export MACOSX_DEPLOYMENT_TARGET=15.0 CARGO_TARGET_DIR="$PWD/target"
cargo test --locked
```

Covers:
- **Policy redaction (`src/policy.rs`):** Custom profile allowlists cannot re-enable sensitive credential fields; ordered query multiplicity preserved.
- **Filter parser (`src/filter.rs`):** Compound `and` clauses, numeric unit parsing (`ms`, `s`, `KB`, `MB`), invalid field/operator rejection.
- **Audit rules (`src/analysis.rs`):** Synthetic 78-field baseline matching, `additional_fields`/`missing_fields` detection, strict host boundary checks, legacy `peer_closures` compatibility.
- **Report escaping (`src/reports.rs`):** HTML entity escaping and CSV formula-injection neutralization (`=`, `+`, `-`, `@`).
- **Storage & encryption (`src/store.rs`, `src/payload.rs`):** SQLCipher opening, AES-GCM external body envelopes, retention pruning, FTS5 search.

### 2. Swift Unit & UI Model Tests

```sh
swift test
```

Runs `tests/InspectorTests/`:
- `InspectorUI.swift` — AppKit/SwiftUI view rendering, Light/Dark theme toggle, and filter syntax highlighting
- `VisualizerTests.swift` — `StatsReport`, `InFlightSnapshot`, `CompareRouteRow`, `ScopedLauncher` presets, `DirectSocketWatcher` process-tree filtering, `DetailInspector` 78-field baseline grid, and Light/Dark offscreen rendering of `VisualizeView`, `CompareView`, and `DetailInspector`
- `Rows.swift` — Exchange row decoding, formatting, and saved filter persistence
- `ScopeTests.swift` — `FlowPolicy` binary identity checks (signing identifier, build hash, UID enforcement, rejection of missing identity)

### 3. Loopback Proxy Integration Suite (`tests/record.py`)

```sh
python3 tests/record.py [path/to/torwaechter]
```

Uses isolated temporary directories, `TORWAECHTER_PASSPHRASE` (never touches macOS Keychain), and ephemeral loopback OpenSSL certificates (`--upstream-ca`, never touches system trust). Verifies:

| Test Case | What It Verifies |
|---|---|
| `test_http` | Developer profile recording, query multiplicity, header/JSON redaction, wrong-passphrase rejection |
| `test_metadata` | Metadata profile withholds paths, queries, headers, and bodies |
| `test_trust` / `test_untrusted_upstream` | `--ca-out` inspection (no private key written) and 502 `upstream-error` when origin root is untrusted |
| `test_scoped_leaf` / `test_leaf_output_boundaries` | `--leaf-out` generates `CA:FALSE` leaf cert, rejects wildcards/existing files/conflicting `--ca-out`, records `tls-handshake-failed` for untrusted clients |
| `test_peer_close_progress` | Distinguishes `connect-closed-before-tls` (`before-tls`) from `client-data` and `server-data` peer closures |
| `test_selective_tunnel` / `test_tunnel_rule_requires_inspection_target` | `--tunnel-without-user-agent` tunnels headerless CONNECTs while inspecting User-Agent CONNECTs on the same host |
| `test_passthrough` | Unlisted HTTPS hosts remain opaque tunnels |
| `test_tunnel_drain` / `test_tunnel_deadline` | Graceful `--drain-ms` completion of delayed responses and `tunnel-drain-timeout` partial byte preservation |
| `test_interrupted_handshake_stage` | Records `interrupted_at: "client-handshake"` when cancelled during setup |
| `test_wait_for_tunnels` / `test_settle_deadline_never_closes_sockets` | `SIGUSR1` + `--settle-ms` quiet detection without forcibly closing open sockets |
| `test_client_reset` / `test_tunnel_reset` / `test_client_reset_with_late_origin_response` | Primary `client`/`origin` reset attribution in `tunnel_failure` and `audit.tunnel_resets`, plus bounded cleanup discarding late origin bytes without counting them as forwarded |
| `test_http2` / `test_http2_truncated` | End-to-end HTTP/2 inspection via `curl --http2` and `interrupted` state on truncated streams |
| `test_large_and_compressed` | Gzip decompression, >16 KiB external encrypted body storage, and >256 KiB `over-limit` marking |
| `test_recover_committed_rows` | Committed rows remain readable after an unclean `SIGKILL` of the recorder process |

### 4. Reports, Exports, and Wasm Sandbox Suite (`tests/reports.py`)

```sh
python3 tests/reports.py [path/to/torwaechter]
```

Verifies:
- HAR import and `compare` classification (`stable` vs `changed` query fields)
- Sanitized export round trips across `json`, `jsonl`, `csv`, `har`, `html`, and encrypted `archive` (confirming sensitive synthetic values never leak into public exports)
- Offline `audit` fingerprinting detection without leaking values
- Sandboxed Wasm `analyze` execution and deterministic trap on infinite-loop fuel exhaustion

---

## Performance Benchmarks

### Loopback Proxy & Concurrency Benchmark

```sh
python3 scripts/bench.py target/release/torwaechter
```

Measures direct vs. proxied median HTTP latency (100 requests after warmups), 4 MiB response throughput (16 transfers), 1,000 concurrent keep-alive sockets, exchange completeness (`1,122 / 1,122`), and idle recorder CPU via `ps`.

### One-Million-Row FTS5 Search Benchmark

```sh
export MACOSX_DEPLOYMENT_TARGET=15.0 CARGO_TARGET_DIR="$PWD/target"
cargo test --release --locked million_records -- --ignored --nocapture
```

Populates 1,000,000 synthetic encrypted SQLCipher rows in a temporary database and times selective FTS5 token queries.

---

## Manual & Live Verification Checklists

### Packaging Smoke Check

1. Run `scripts/package-local.sh` and note the printed `.app` path under `target/dist/stage-*/`.
2. Confirm `codesign --verify --deep --strict` succeeds and `ditto`/ZIP integrity passes.
3. Launch the packaged app and verify the status bar shows `Idle` and recording starts cleanly on loopback without prompting for admin privileges.
4. If testing a disposable macOS Keychain-backed database, delete the test database and remove its temporary Keychain item afterwards.

### Controlled Live Session Comparison (`scripts/validate-session.py`)

When running an optional authorized live comparison against a client you control:

1. Start a fresh session with an explicit profile and narrow `--inspect` list.
2. Restore client proxy settings before stopping Torwächter; remove any temporary client certificate trust and delete the public `.pem` file afterwards.
3. Run:
   ```sh
   python3 scripts/validate-session.py SESSION_ID --version APP_VERSION --db PATH
   ```
4. Always record proxy configuration, routing scope, and client build alongside results. Remember that an untriggered collector, bypassed connection, or failed handshake cannot establish absence of data collection.

### Testing Limitations & Guardrails

- Do **not** run network-generating tests (`tests/record.py`, `scripts/verify-local.sh`, `scripts/bench.py`) during passive, existing-connections-only investigations.
- Automated suites do not verify live Network Extension activation, Developer ID notarization, Intel (`x86_64`) compatibility, or Homebrew tap installation; test those manually on a clean macOS machine before distributing signed builds.
