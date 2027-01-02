# Torwächter User Guide

Torwächter is a local, consent-based HTTP and HTTPS privacy inspector for macOS 15+. It combines a Rust proxy and SQLCipher storage CLI with a native SwiftUI inspector app.

Torwächter binds strictly to IPv4 loopback (`127.0.0.1`). It never changes macOS system proxy settings, installs trusted certificates into your keychain, bypasses certificate pinning, or disables upstream TLS verification.

---

## Requirements

- macOS 15 or later (primary target: Apple Silicon)
- Stable Rust toolchain (`rustup.rs`)
- Xcode Command Line Tools (`swift`, `clang`, `plutil`)
- CMake (for building bundled SQLCipher)
- Python 3 (for local verification suites)

## Installing the Notarized macOS App

Prebuilt, Developer ID–signed and Apple-notarized builds for Apple Silicon macOS 15+ are published on [GitHub Releases](https://github.com/HendrikReh/torwaechter/releases/latest):

1. Download `Torwaechter-v0.4.2-macos-arm64.zip` and `SHA256SUMS`.
2. Verify the download and signature before opening:
   ```sh
   shasum -a 256 -c SHA256SUMS --ignore-missing
   ditto -x -k Torwaechter-v0.4.2-macos-arm64.zip /tmp/torwaechter-unpack
   codesign --verify --deep --strict /tmp/torwaechter-unpack/Torwaechter.app
   spctl --assess --type execute -vv /tmp/torwaechter-unpack/Torwaechter.app
   ```
3. Move `Torwaechter.app` into `/Applications/`. Installing in `/Applications/` is required if you plan to enable the optional Connection Monitor system extension.

## Quick Start (Build from Source)

Build the CLI and start a local recording session:

```sh
export MACOSX_DEPLOYMENT_TARGET=15.0
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked
target/debug/torwaechter --db "$HOME/torwaechter.db" record --profile audit
```

The command prints a JSON startup line with the listening loopback `port` (default `8877`) and `session` ID. Point a consenting client at `http://127.0.0.1:8877`, reproduce the traffic you want to inspect, restore the client's routing, and press **Ctrl-C** to drain and flush the store.

To launch the native SwiftUI inspector alongside the built CLI:

```sh
swift run Torwaechter
```

Or build an ad-hoc signed desktop app bundle under `target/dist/`:

```sh
scripts/package-local.sh
```

---

## Recording Profiles & Optional Redaction

Redaction is **off by default** during local recording so all headers, query parameters, and structured JSON/form bodies are stored unredacted inside your local SQLCipher-encrypted database.

Turn redaction on explicitly with `--redaction` (or in the **Record Setup** sheet via **Redact sensitive data**):

| Profile | Redaction OFF *(default)* | Redaction ON (`--redaction`) | Best For |
|---|---|---|---|
| `metadata` | Omitted (`withheld`) | Omitted (`withheld`) | Sensitive apps where only host, timing, byte counts, and coverage are appropriate |
| `audit` *(default)* | Full path, query values, all headers, and full JSON/form bodies | Path + ordered query keys (sensitive values redacted); safe header allowlist only; JSON shape only (`[withheld]`) | Local inspection by default, or privacy/telemetry audits when `--redaction` is enabled |
| `developer` | Full path, query values, all headers, and full JSON/form bodies up to 256 KiB | Safe header allowlist + sanitized JSON/form bodies up to 256 KiB (credentials redacted) | Debugging API payloads with or without credential redaction |
| `custom` | Path, headers, query, and JSON fields matching `--include` (no automatic credential exclusion) | Same `--include` allowlist, with built-in credential exclusions always winning | Targeted capture of an explicitly approved field list |

### Optional Redaction Controls

- `--redaction` — Opt in to redacting sensitive headers (non-allowlisted headers become `[redacted]`), credentials/tokens/URLs, and (in `audit` profile) JSON leaf values (`[withheld]`). Numeric LLM token counters (`max_tokens`, `input_tokens`, `output_tokens`, `cache_read_input_tokens`, etc.) remain preserved when redaction is enabled.
- `--redact field1,field2` — Add custom field/header names to withhold (automatically enables `--redaction`).
- `--max-body-kb <64..16384>` — Maximum inspected and decompressed request/response body size in KiB (default `2048` KiB = 2 MiB). Supports `gzip`, `deflate`, `br` (Brotli), and `zstd` response/request encodings, plus structured Anthropic/OpenAI SSE stream summaries.
- `--include field1,field2` — Used with `--profile custom` to allow specific field names. When `--redaction` is enabled, built-in credential exclusions (`auth`, `cookie`, `password`, `token`, `apikey`, `secret`, `session`, `jwt`, `bearer`, PEM blocks, URLs, etc.) **always win**, even if listed in `--include`.
- **Important limit:** Redaction is heuristic. Paths, custom query parameters, and unrecognized keys can still contain personal data. Use `metadata` for sensitive accounts and review before sharing any output.

---

## Inspecting HTTPS Explicitly

By default, HTTPS `CONNECT` requests pass through as **opaque tunnels** (`coverage: "tunnel"`). Torwächter records only host, timing, and byte counts.

To inspect HTTPS traffic for a specific lab client you control, opt in to exact hostnames (wildcards are rejected) using one of two certificate modes:

### 1. Temporary Session CA (`--ca-out`)

```sh
torwaechter --db "$HOME/torwaechter.db" record \
  --profile audit \
  --inspect example.test \
  --ca-out session.pem
```

Torwächter generates an ephemeral 24-hour root in memory, signs a leaf key in memory for the listed hostnames, drops the signing key before listening, and writes only the **public** certificate to `session.pem`. Trust `session.pem` explicitly inside your test client only, then remove trust and delete `session.pem` when finished.

### 2. Direct Self-Signed Leaf Certificate (`--leaf-out`)

```sh
torwaechter --db "$HOME/torwaechter.db" record \
  --profile audit \
  --inspect example.test,api.example.test \
  --leaf-out server.pem
```

Writes a self-signed non-CA TLS server certificate (`CA:FALSE`, `Digital Signature`) whose Subject Alternative Names list the exact `--inspect` hosts. Useful for clients that prefer direct leaf trust (note that Chromium on macOS ignores trust entries that carry a hostname policy string).

### 3. Zero-Certificate Reverse Proxy (`--reverse-upstream`)

When you only want to inspect a single API origin (such as Anthropic's Messages API with Claude Code) without configuring `NODE_EXTRA_CA_CERTS` or any session certificate, start Torwächter with `--reverse-upstream`:

```sh
torwaechter --db "$HOME/torwaechter.db" record \
  --reverse-upstream https://api.anthropic.com
```

Then point your client at the loopback listener:

```sh
ANTHROPIC_BASE_URL=http://127.0.0.1:8877 claude
```

Torwächter forwards origin-form requests over verified upstream HTTPS (`https://api.anthropic.com`), records the full request/response exchange (including Anthropic SSE token usage and tool calls), and never disables upstream TLS verification. Note that reverse-proxy mode only observes traffic sent to that upstream — use Forward MITM Proxy mode if you also want to inspect sidecar telemetry (Statsig, Sentry, etc.).

### Lab Origins (`--upstream-ca`)

Upstream connections always verify against public root certificates. When testing against a local lab server with its own root CA, pass `--upstream-ca origin-root.pem`.

---

## Mixed TLS Clients, Graceful Drain, and Settling

Some applications combine multiple clients against the same host where only some accept an inspection certificate.

- **Selective tunneling:** `--tunnel-without-user-agent api.example.test` leaves `CONNECT` requests without a `User-Agent` header as end-to-end encrypted opaque tunnels while inspecting requests that include the header. Every host passed here must also appear in `--inspect`.
- **Graceful shutdown (`--drain-ms`):** On `SIGINT` or `SIGTERM`, Torwächter stops accepting new connections and waits up to `--drain-ms` (default `2000`, max `120000`, `0` for immediate stop) for active exchanges and tunnels to complete. Always restore client proxy routing before stopping the recorder.
- **Waiting for background tunnels (`--settle-ms`):** Combine `--tunnel-without-user-agent` with `--settle-ms <1100..300000>`. After restoring client routing, send `SIGUSR1` once to the recorder process. Torwächter keeps sockets open without closing them and prints a JSON `settle` event (`initial`, `remaining`, `elapsed_ms`, `quiet`) once no selected tunnels remain active for 1 uninterrupted second (or when the deadline expires).

### Coverage and Failure Diagnostics

| Coverage Value | Meaning |
|---|---|
| `inspected` | Plain HTTP or inspected HTTPS exchange recorded under the active profile |
| `tunnel` | Opaque HTTPS `CONNECT` relay that closed cleanly |
| `tls-established` | Client TLS handshake succeeded on an inspected host |
| `tls-handshake-failed` | Client TLS handshake failed; see `tls_failure` (e.g., `unknown-ca`, `peer-closed`) and `tls_progress` |
| `connect-closed-before-tls` | Client closed the `CONNECT` tunnel before sending any TLS bytes |
| `tunnel-error` | Socket error during an opaque relay; see `tunnel_failure` (`side`, `operation`, `kind`, `client_eof`, `origin_eof`) |
| `tunnel-drain-timeout` | Relay remained open past the `--drain-ms` shutdown deadline |
| `tunnel-interrupted` / `interrupted` | Relay or setup cancelled before completion (`interrupted_at` records setup stage) |
| `upstream-error` | Proxy failed to connect to or verify the upstream origin |
| `imported` | Record created via `import` |

When a TCP reset occurs on one side of an opaque tunnel, Torwächter stops forwarding, sends `FIN` to the surviving side (if not already at EOF), and discards up to 64 KiB of late data for up to 250 ms to avoid secondary resets while preserving the primary `tunnel-error` and accurate forwarded byte counts.

---

## Listing, Filtering, and Searching

```sh
torwaechter --db "$HOME/torwaechter.db" list \
  --session SESSION_ID \
  --limit 100 \
  --filter 'method == GET and host endswith "example.test" and duration > 200ms'
```

`list` outputs newest records first as JSON Lines (including live rule `findings`). **Do not publish raw `list` output**, as it may contain sensitive local data.

### Supported Filter Syntax

Join conditions with ` and `.

- **String fields** (`==`, `!=`, `contains`, `endswith`): `method`, `host`, `path`, `coverage`, `protocol`, `privacy.category`, `session`, `app`, `process`, `text`
- **Full-text indexed search** (at most one per query): `text matches "phrase"` (uses SQLite FTS5 over indexed summary fields; `text contains` performs a substring scan including hydrated bodies)
- **Numeric fields** (`==`, `!=`, `>`, `<`, `>=`, `<=`):
  - `response.status`
  - `duration` (units: `ms`, `s`)
  - `request.size`, `response.size` (units: bytes, `KB`, `MB`)

---

## Auditing, Comparing, Exporting, and Plugins

### Session Statistics (`stats`)

```sh
torwaechter --db "$HOME/torwaechter.db" stats \
  --session SESSION_ID \
  --app "Claude Code" \
  --bucket-ms 5000
```

Aggregates 100% of matching SQLCipher records (without the 250-row display limit) into per-app, per-category, per-host directional byte counts (split by inspected vs. opaque tunnel), and time-bucketed outbound/inbound series. Combine `record --live-progress` to stream periodic non-persistent `inflight` byte counters for active SSE streams and tunnels on stdout.

### Direct Bypass Socket Check (`sockets`)

```sh
torwaechter sockets --app "Claude Code"
```

Uses read-only macOS `libproc` inspection (without opening the SQLCipher database or touching Keychain) to count live external outbound sockets opened by matching processes outside `127.0.0.1`, broken down by HTTPS (`443`), DNS (`53`), and other ports. Short-lived sockets between polls can be missed.

### Privacy Audit

```sh
torwaechter --db "$HOME/torwaechter.db" audit --session SESSION_ID [--rules custom-rules.json]
```

Evaluates built-in rules (`src/rules.json`, plus any local `--rules` file supporting both query `fields` and JSON `body_fields` / `body_minimum`) and host-agnostic offline heuristics without contacting observed hosts. Returns aggregate `coverage`, `tls_failures`, `peer_closures`, `tunnel_resets`, match counts, and up to 1,000 findings. In addition to exact host rules, Torwächter flags high-entropy opaque outbound POST payloads (`opaque-payload`, recording scalar `entropy_bits` and `opaque_blob_bytes` without storing raw ciphertext), host-agnostic cloaked Sift-like or ≥15-parameter tracking beacons on rotated domains, sensitive context keys (`t`, `u`, `rf`, `uu`, `ui`) riding along on tracker beacons (`sensitive_context_fields`, key names only), and JSON-body device fingerprinting. For `fingerprinting` rules, findings report `additional_fields` and `missing_fields` relative to the 78-field reference baseline.

### Compare Two Sessions

```sh
torwaechter --db "$HOME/torwaechter.db" compare FIRST_SESSION SECOND_SESSION
```

Groups requests and byte totals by `METHOD host/path` and classifies query parameters as `added`, `removed`, `stable`, `changed`, or `withheld`. Stable fields across sessions are candidates for manual privacy review.

### Export & Import

Preview what an export keeps by omitting `--out`:

```sh
torwaechter --db "$HOME/torwaechter.db" export --session SESSION_ID --format html
```

Write a sanitized report (`json`, `jsonl`, `har`, `csv`, `html`) with `--out`:

```sh
torwaechter --db "$HOME/torwaechter.db" export \
  --session SESSION_ID \
  --format html \
  --out report.html
```

- Public exports remain sanitized by default: they strip bodies, headers, client metadata, and raw field values, and replace hosts/paths with `redacted.invalid/` unless you pass `--keep-routes`.
- Pass `--unredacted` (or enable **Include unredacted local data** in Reports) only when you explicitly want full unredacted local records written to disk. Review carefully before sharing.
- Timestamps, sizes, recognized field names, and findings can still be identifying — review every export before sharing.
- **Full-fidelity encrypted archive:** Use `--format archive` with a separate passphrase (minimum 16 characters) in `TORWAECHTER_ARCHIVE_KEY`. Never share archives publicly.
- **Import:** `torwaechter --db PATH import FILE --format har|json|jsonl|csv|archive` creates a new session ID. Public imports are capped at 32 MiB and import metadata only.

### Wasm Analysis Plugins

```sh
torwaechter --db "$HOME/torwaechter.db" plugin analyzer.wasm --session SESSION_ID
```

Runs a sandboxed Wasm module exporting `analyze(status: i32, req_bytes: i64, resp_bytes: i64, param_count: i32) -> i32` across up to 10,000 recent records with no host imports, a 4 MiB memory cap, and execution fuel limits.

### Listing, Renaming, and Deleting Sessions

```sh
# List all recorded sessions with optional friendly labels and record counts
torwaechter --db "$HOME/torwaechter.db" sessions

# Attach a friendly display label (stored in encrypted SQLCipher session_meta)
torwaechter --db "$HOME/torwaechter.db" rename SESSION_ID "Claude Code — Cold Start"

# Clear a label back to the raw immutable session ID
torwaechter --db "$HOME/torwaechter.db" rename SESSION_ID ""

# Permanently erase a session and its label
torwaechter --db "$HOME/torwaechter.db" delete SESSION_ID
```

---

## Encryption, Storage, and Retention

- Databases are encrypted with **SQLCipher** (including `session_meta` display labels). Keys are generated randomly per absolute database path and stored in macOS Keychain. Keep the database path stable, or set `TORWAECHTER_PASSPHRASE` in the environment for isolated automation without Keychain entries.
- Large structured bodies (>16 KiB) are encrypted separately with AES-GCM under an independent per-database key stored inside SQLCipher.
- Automatic retention pruning defaults to **30 days** (`--days`) or **10,000 MB** (`--quota-mb`) of serialized records, evaluated on startup, every 128 records, and shutdown (also pruning orphaned `session_meta` rows).
- Saved App Profiles are stored locally in `~/Library/Application Support/Torwaechter/profiles.json` (`0600` permissions). Fresh installs start empty with zero pre-selected apps.

---

## Native SwiftUI Inspector, App Profiles & Optional Network Extension

- **Neutral Launch & Persisted App Profiles (`/Applications/Torwaechter.app` or `swift run Torwaechter`):** Launches cleanly in an idle, non-app-fixated state (`Idle · Nothing is being recorded yet`). Use **Set Up New App…** (or the **Setup Wizard** toolbar button) to walk through the 5-step **App Monitoring Setup** wizard:
  1. **Target:** Choose **macOS Application (`.app`)**, **CLI Tool or Command**, or **Generic Local Proxy** — or pick an optional **Starter Template** (**Claude Code CLI — Complete Privacy Audit**, **Claude Code CLI — Quick API**, or **Claude for Mac (Electron)**).
  2. **Preflight:** Read-only checks verify the binary/bundle, auto-detect Electron/Chromium apps & non-invasive running state, check loopback port availability (with one-click next-free-port), and detect `iTerm2`, `Terminal.app`, and the optional Network Extension.
  3. **Capture Policy:** Custom targets default to **Safe Discovery Mode** (empty inspected hosts = encrypted tunnels + plain HTTP, zero TLS certificates needed). You can add specific hosts upfront or right-click any discovered host in **Overview** / **Traffic** → **Add Host to Profile** later.
  4. **Consent & Save Profile:** Review loopback/ephemeral-cert boundaries and save a reusable **App Profile** into `profiles.json`.
  5. **Launch & Live Check:** Start the local loopback proxy, launch in **iTerm2**, **Torwächter Console**, **Terminal.app**, or **Copy Command**, and watch live *"Waiting for first request… → Receiving traffic!"* confirmation.
- **Sidebar Profiles & Unified Workspace:**
  - **Profiles:** Saved App Profiles appear in the left sidebar (safe click opens **Record / Edit Profile**, inline `▶` starts recording in 1 click, right-click offers **Start / Edit / Duplicate / Delete**) and in the Menu Bar **Record Profile** submenu.
  - **Overview:** Native Swift Charts directional host flow (Incoming vs. Outgoing, Inspected vs. Opaque Tunnel, right-click **Add Host to Profile**), mirrored bidirectional timeline with clickable finding/error markers, live in-flight pill, 24-hour cert expiry warning, and privilege-free `libproc` **Bypass alert**.
  - **Traffic & 4-Tab Syntax-Highlighted Detail Inspector:** Color-coded method, status family, and latency table paired with **Overview** (LLM Summary card with model/tokens/tools + expandable System Prompt & Conversation Turns preview, privacy inferences, dedicated **Sensitive Context on Tracker Beacon** callout for `t`/`u`/`rf`/`uu`/`ui`, 78-field Sift baseline grid, grouped fields), **Headers** (searchable Request/Response/Query tables with `[redacted]`/`[withheld]` pills and copy), **JSON** (Light/Dark JSON & SSE syntax highlighting with line numbers and search), and **Trust** (process attribution, verbatim TLS/tunnel failure evidence, opt-in **Resolve CNAME** third-party cloaking check with zero automatic DNS lookups, directional byte bar, and scope boundaries).
  - **Compare:** Side-by-side **Sessions (A vs B)** delta cards, host delta chart, and field-stability badges plus **Request Turn Diff** for inspecting prompt/tool growth between consecutive API turns.
  - **Audit & Export:** Integrated directly in the sidebar with two-step **1. Preview Sanitized → 2. Save Export…** and opt-in `--unredacted` export.
  - **Dual-Mode Colored Console Drawer (`⌘J`):** Resizable bottom drawer switching between **Scoped Terminal** (live 16/256/24-bit ANSI-colored PTY with search & plain copy) and **Live Traffic Log** (`tail -f`-style clickable color-coded stream with `All | Findings | Errors | API | Telemetry` filter pills).
  - **Session Management:** Right-click any session in the sidebar (or scope chip / `⋯` menu) to **Rename Session…** (persisted in SQLCipher), **Clear Label**, or **Delete Session…** (confirmation alert; blocked while actively recording).
- **Optional Connection Monitor:** Integrated directly in the sidebar (and menu bar). Requires a signed, provisioned build with Apple Network Extension entitlements (included in notarized releases and auto-enabled by `scripts/package-local.sh` when `~/.config/torwaechter/release.env` is present) installed under `/Applications/` and explicitly approved in System Settings. Choosing an `.app` bundle automatically discovers and verifies nested helper binaries (such as Chrome and Electron helpers) and observes TCP and UDP/QUIC (`NEAppProxyUDPFlowHandling`) connection starts (matching signing ID, build hash, and UID) without redirecting traffic into the proxy or inspecting payloads.

---

## Going Beyond the Proxy (Local OS & Binary Auditing)

A network proxy observes wire traffic and socket metadata, but cannot observe local macOS queries before transmission (`sysctl`, IOKit, Keychain, filesystem scans) or read payloads encrypted at the application layer before TLS. When Torwächter surfaces an `opaque-payload` alert or a suspicious native helper, pair it with two complementary defensive layers on Apple Silicon macOS (without disabling SIP):

1. **Bundle, Entitlements & Runtime OS Triage:**
   - Check entitlements and imported native symbols with `codesign -d --entitlements -`, `otool -L`, and `nm -u` (looking for `sysctl`, `IORegistry`, `IOHID`, `SecItem`, `proc_list`, `getenv`), and inspect Electron `app.asar` / `.node` addons.
   - Trace live child processes, file opens, and IOKit client opens on signed Hardened Runtime apps using Apple's built-in `sudo eslogger exec open iokit_open` and `sudo fs_usage -w -f filesys <PID>`.
2. **Static Native ARM64/ARM64e Analysis with [Hopper Reverse Toolkit](https://hendrikreh.github.io/hopper_reverse_toolkit/):**
   - Load native Mach-O binaries or `.node` addons into Hopper 6 and use **Explain This Branch**, **Explain This Call (`--compare-paths`)**, and **Explain This Memory** to trace proxy-evasion checks (`getenv("HTTP_PROXY")`), OS probe callers, and struct serialization before an `opaque-payload` upload — keeping verified byte-level reports across app releases in **Hopper Investigations**.

For a complete step-by-step walkthrough, read [Deep Dive: Monitoring & Auditing Claude Code for Mac with Torwächter and Hopper Reverse Toolkit](claude-code-audit-deep-dive.md).
