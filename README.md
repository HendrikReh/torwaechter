# Torwächter

Local, consent-based HTTP and HTTPS privacy auditing for applications you control on macOS 15+. The Rust CLI binds strictly to IPv4 loopback (`127.0.0.1`). It never sets a system proxy or installs a trusted certificate.

**Links:** [Website](https://hendrikreh.github.io/torwaechter/) · [Download v0.4.1 (macOS Apple Silicon)](https://github.com/HendrikReh/torwaechter/releases/latest) · [User guide](docs/user-guide.md) · [Claude Code + Hopper Deep Dive](docs/claude-code-audit-deep-dive.md) · [Developer guide](docs/developer-guide.md) · [Testing guide](docs/testing-guide.md) · [Architecture](ARCHITECTURE.md) · [Changelog](CHANGELOG.md)

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="site/assets/views/workspace-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="site/assets/views/workspace-light.png">
    <img src="site/assets/views/workspace-light.png" alt="Torwächter Pro workspace showing persisted App Profiles, color-coded Traffic table, dual-mode ANSI Console Drawer, and 4-tab syntax-highlighted Detail Inspector." width="100%">
  </picture>
</p>

## Install on macOS (Apple Silicon)

Download the signed and notarized `Torwaechter-v0.4.1-macos-arm64.zip` from the [latest release](https://github.com/HendrikReh/torwaechter/releases/latest), verify its checksum and Apple notarization, unpack the archive, and move `Torwaechter.app` into `/Applications/`:

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing
ditto -x -k Torwaechter-v0.4.1-macos-arm64.zip /tmp/torwaechter-unpack
codesign --verify --deep --strict /tmp/torwaechter-unpack/Torwaechter.app
spctl --assess --type execute -vv /tmp/torwaechter-unpack/Torwaechter.app
```

`Torwaechter.app` bundles both the SwiftUI inspector and `torwaechter-cli`, plus the optional Network Extension (`de.hendrikreh.torwaechter.flow`) ready for explicit user activation once installed in `/Applications/`.

## Build and run from source

Use stable Rust, Xcode command line tools, CMake, and Python 3 for the local integration suite.

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked
cargo test --locked
python3 tests/record.py
target/debug/torwaechter --db "$HOME/torwaechter.db" record --profile audit
```

Configure one consenting client to use HTTP proxy 127.0.0.1 port 8877. Stop with Ctrl-C to drain the writer. Standard HTTPS connections are opaque tunnels with byte counts. For an isolated lab client, start a new session with `--inspect example.test --ca-out session.pem` and explicitly trust that public certificate only in that client. Use a fresh file for each run. The signer is dropped before listening. The leaf key lives only in memory. The certificate expires in 24 hours. Remove the client trust setting and public file afterwards. No pinning bypass or verification disable switch is provided. Upstream verification uses public roots or, for a test origin, only the root given with `--upstream-ca`.

For clients that support direct server certificate trust, the CLI also accepts `--inspect example.test --leaf-out server.pem`. Choose one output mode per session. This public certificate is self-signed, has CA disabled and permits digital signatures for TLS server authentication. Its subject alternative names contain the complete inspection list. All listed hosts share one key, so keep the list narrow. Only trust the exact session certificate for SSL and remove trust when finished. The CLI makes no changes to system trust. [Chromium on macOS](https://chromium.googlesource.com/chromium/src/+/main/net/cert/internal/trust_store_mac.cc#113) ignores trust settings that include a hostname policy string.

For failed client TLS negotiations, `list` includes a bounded `tls_failure` category and `audit` aggregates `tls_failures`. An unknown CA alert reports the client's reason for rejecting a chain. A peer closing the socket alone cannot identify the cause. Older records keep their coverage counts without a reason.

```sh
target/debug/torwaechter --db "$HOME/torwaechter.db" list --filter 'method == GET and host endswith "example.test"'
target/debug/torwaechter --db "$HOME/torwaechter.db" list --session SESSION_ID
target/debug/torwaechter --db "$HOME/torwaechter.db" stats --session SESSION_ID --bucket-ms 5000
target/debug/torwaechter --db "$HOME/torwaechter.db" sockets --app "MyApp"
target/debug/torwaechter --db "$HOME/torwaechter.db" sessions
target/debug/torwaechter --db "$HOME/torwaechter.db" rename SESSION_ID "Baseline Run"
target/debug/torwaechter --db "$HOME/torwaechter.db" delete SESSION_ID
```

The first command of a recording session prints its port and session ID as JSON. List output contains sensitive local data. Do not publish it directly. Filters accept method, host, path, coverage, protocol, privacy.category, session, app, process and text with ==, !=, contains and endswith. Numeric fields include duration (milliseconds or s), response.status, request.size and response.size (bytes, KB or MB).

### Mixed TLS clients

When several clients use one host and only some accept inspection, the CLI can leave connections end-to-end encrypted if the outer CONNECT request omits the User-Agent header.

```sh
target/debug/torwaechter --db "$HOME/torwaechter.db" record --profile custom \
  --inspect api.example.test --leaf-out session.pem \
  --tunnel-without-user-agent api.example.test
```

This optional rule applies only to exact names also listed in `--inspect`. The proxy checks header presence before answering CONNECT and never needs the header value for routing. Header presence can vary between versions, and any client can supply the header. Use it only as a routing hint. A tunnel lets the client validate the origin directly. Its byte counts cannot confirm HTTP status, message delivery or content.

The audit's `peer_closures` table counts all observed peer closures by the last data direction. `before-tls` means the tunnel closed before the proxy received any TLS bytes. These records have coverage `connect-closed-before-tls`. Closures after client bytes (`client-data`), server bytes (`server-data`) or subsequent client bytes (`client-reply`) remain in `tls_failures` as well. Avoid summing the two tables. A legacy peer closure with no progress data counts as `unknown`. No handshake bytes or error messages are saved for this diagnostic.

### Stopping a session

Restore client routing before stopping the proxy. On SIGINT or SIGTERM the recorder closes the listener, asks HTTP connections to finish pending exchanges and lets open tunnels drain concurrently. The default grace period is two seconds. Set `record --drain-ms 60000` for up to one minute, or use `0` for immediate shutdown. The maximum is 120000 ms. One deadline applies to all connections. Flushing the local recording store can take additional time. If a client reads proxy settings only at launch, restore its usual settings and quit it gracefully while the listener is still available. Reopen it after removing the temporary trust setting. This avoids leaving helpers pointed at a closed port.

A completed opaque relay has coverage `tunnel`. A socket failure has coverage `tunnel-error` and the optional `tunnel_failure` object records the side, operation, error category and whether either side had already reached EOF. For a CONNECT interrupted before relay startup, see `interrupted_at` for the last setup stage. A redundant shutdown on a socket already disconnected after EOF is harmless. Active relays that exceed the shared deadline have coverage `tunnel-drain-timeout`. Other cancellations during relay use `tunnel-interrupted`. Byte counts include successful writes to each destination even on partial relays. They cannot establish HTTP status or delivery. Earlier versions could leave open tunnels as `interrupted` without final counts.

After a TCP reset, the relay stops forwarding and sends FIN to the surviving socket if it has not already reached EOF. It discards up to 64 KiB of late data for up to 250 ms to reduce secondary resets caused by closing a socket with unread data. The shared shutdown deadline still applies. The original reset remains a tunnel error. Discarded bytes never count as forwarded traffic.

### Waiting for mixed clients to finish

For a client with many background connections, add `--settle-ms 150000` to the mixed-client example. After moving routing back to normal, send SIGUSR1 once to that recorder process. Only send it to a process started with this option. Wait for a JSON line on standard output containing `settle`. The recorder keeps accepting connections and leaves both halves of every tunnel open.

The timer starts on the signal. `quiet` is true after one uninterrupted second with no selected CONNECTs in setup or relay. New arrivals reset that quiet period. The event also includes the initial and remaining counts and elapsed milliseconds. A deadline reached with connections still open is reported as `quiet: false`. It never forces a socket closed. The counts cover only opaque tunnels selected by `--tunnel-without-user-agent`. They cannot guarantee that an application has finished working or will stay idle.

For a controlled test, keep the listener available until the client quits, then stop recording and remove temporary trust before restarting the client. A peer can still abort a connection. `audit` counts TCP resets by socket side under `tunnel_resets` as a subset of `tunnel-error`. The socket side describes where the proxy observed a reset. It does not identify which process or network device caused it. No encrypted operations are replayed.

## Privacy and coverage

* Metadata omits paths, headers, parameters and content. Audit keeps ordered query fields, masks known secrets and records JSON shape. Developer retains sanitized structured JSON and forms. Custom keeps values selected by `--include field1,field2`. `--redact name` adds exclusions. Secret exclusions win.
* Redaction is heuristic. Paths, arbitrary query values and unrecognized fields may contain personal data or secrets. Use metadata for sensitive applications. No application attribution is implied by an explicit proxy. Any local process able to reach the port can use it. Use a single-user test environment.
* SQLCipher encrypts the database. macOS Keychain stores a random key per absolute database path. Keep the path stable. Isolated automation may provide a strong TORWAECHTER_PASSPHRASE via its environment before creating the store. Default retention uses 30 days or 10,000 MB of serialized records, whichever comes first. Checks run at startup, every 128 records and shutdown. Deleted space is reusable inside the database.
* Hyper streams HTTP bodies and forwards trailers. Inspection uses at most 256 KiB per body including gzip expansion. Oversized, interrupted or unsupported content is marked. WebSocket message sizes and opcodes, SSE boundaries and gRPC envelope lengths are summaries. Long streams are recorded on close. A full queue reports loss and triggers a nonzero exit.
* Test fixtures run on loopback with temporary keys. They make no macOS trust changes. They cannot establish that a specific installed application used the proxy.

Licensed under Apache-2.0.

## Native inspector

Open `/Applications/Torwaechter.app` (or run `swift run Torwaechter` from a source checkout after building the CLI). Torwächter launches cleanly into a neutral, general-purpose single-window macOS Pro workspace with calibrated Light & Dark themes and nothing pre-selected until you choose a saved App Profile or set up a new app:

* **Persisted App Profiles & Universal Setup Wizard:** Click **Set Up New App…** (or the **Setup Wizard** toolbar button) to configure any **macOS Application (`.app`)**, **CLI Tool or Command**, or **Generic Local Proxy** — or start from optional **Starter Templates** (**Claude Code CLI — Complete Privacy Audit**, **Claude Code CLI — Quick API**, **Claude for Mac**). Read-only preflight auto-detects Electron/Chromium bundles and running state, checks loopback port availability and installed terminals (`iTerm2` / `Terminal.app`), defaults custom apps to **Safe Discovery Mode** (zero certs needed), and saves reusable profiles to `~/Library/Application Support/Torwaechter/profiles.json` (`0600`). Saved profiles live in the sidebar **Profiles** section (safe click to review/edit, inline `▶` for 1-click recording, right-click to duplicate/delete) and in the Menu Bar **Record Profile** submenu.
* **Unified Sidebar Workspace:** Switch between **Overview** (Swift Charts directional host flow, bidirectional timeline, live in-flight bytes, and privilege-free `libproc` bypass alerts), **Traffic** (color-coded method, status family, and latency table with right-click **Add Host to Profile**), **Compare** (Session A vs B deltas plus **Request Turn Diff**), **Audit & Export** (two-step **Preview Sanitized → Save Export…**), and **Connection Monitor** (integrated Network Extension panel) — all in one window.
* **4-Tab Syntax-Highlighted Detail Inspector:** Inspect any exchange across **Overview** (LLM Summary card with model, token pills, and expandable System Prompt / Conversation Turns preview, privacy inferences, dedicated **Sensitive Context on Tracker Beacon** callout for `t`/`u`/`rf`/`uu`/`ui`, 78-field Sift baseline grid, and grouped fields), **Headers** (searchable Request/Response/Query tables with `[redacted]`/`[withheld]` pills and copy), **JSON** (Xcode-calibrated Light/Dark JSON & SSE syntax highlighting with line numbers and search), and **Trust** (process attribution, verbatim TLS/tunnel failure evidence, opt-in **Resolve CNAME** third-party cloaking check, and directional byte bar).
* **Dual-Mode Colored Console Drawer (`⌘J`):** Resizable bottom drawer combining **Scoped Terminal** (live 16/256/24-bit ANSI-colored PTY with search & plain copy) and **Live Traffic Log** (`tail -f`-style clickable color-coded stream with `All | Findings | Errors | API | Telemetry` filter pills), plus `iTerm2` and `Terminal.app` launch handoff.
* **SQLCipher Session Management & About:** Right-click any session in the sidebar to **Rename Session…** (stored in encrypted SQLCipher `session_meta` alongside the immutable session ID) or **Delete Session…** (with confirmation alert and active-recording protection). Open **About Torwächter** for version, hardware/CLI diagnostics, and one-click problem report copy.

Sessions and saved profiles are stored under `~/Library/Application Support/Torwaechter`. Saved filter strings are kept in user preferences, so avoid putting sensitive values there. Run `swift test` to exercise the Swift data model and offscreen Light/Dark UI snapshots.

## Optional network extension

The connection monitor requires a signed, provisioned application and provider installed under `/Applications/` (included in the notarized macOS release or built locally with `WITH_EXTENSION=1`). Click the **Connection monitor** toolbar button (or open it from the menu bar) to activate the system extension, pick signed apps (automatically discovering nested helper bundles such as Chromium and Electron helpers), start, refresh, and stop. An update to a selected binary requires a new selection. The scope requires matching signing identifier, build hash, and user ID; missing identity is excluded.

Connections continue through macOS unchanged. The provider observes both TCP and UDP/QUIC (`NEAppProxyUDPFlowHandling`) connection starts (up to 200 in memory with an overflow counter) and never inspects payloads or redirects traffic into the explicit proxy. A UDP connection alone cannot establish QUIC use.

## Privacy evidence

Run `torwaechter --db PATH audit --session SESSION_ID` for JSON evidence and coverage counts. Findings appear in the inspector and match `privacy.category == fingerprinting` or `privacy.category == opaque-payload`. The built-in rules in [rules.json](src/rules.json) also serve as the format for extra local `--rules` files (supporting query `fields` as well as JSON `body_fields` / `body_minimum`). Alongside exact route rules, offline heuristics flag high-entropy opaque outbound POST payloads (possible app-layer encrypted telemetry, using scalar Shannon entropy without storing raw ciphertext), host-agnostic cloaked Sift-like or ≥15-parameter tracking beacons on rotated domains, sensitive context keys (`t`, `u`, `rf`, `uu`, `ui`) riding along on tracker beacons (`sensitive_context_fields`), and JSON-body device fingerprinting. A route or heuristic match is evidence of a request, not proof of vendor identity, intent, or delivery. The report retains up to 1,000 findings with an omitted count. For investigating local OS queries or app-layer encrypted native binaries beyond the proxy, see [Auditing Claude Code for Mac with Torwächter & Hopper Reverse Toolkit](docs/claude-code-audit-deep-dive.md).

The [published Claude Desktop investigation](https://unbiasedbob.com/anthropic-fingerprinting/) supplies the baseline field names. Tests generate fictional values for all 78 fields and one new field. They do not contact any vendor. For an optional live comparison, initiate a separate session in a client you control, stop it, then run `python3 scripts/validate-session.py SESSION_ID --version APP_VERSION --db PATH`. Record the proxy configuration and client build alongside the result. A connection outside the proxy, a failed handshake or an untriggered collector cannot establish absence of collection.

## Comparison and portability

Use `compare FIRST SECOND` with two session IDs. Counts, byte totals and observed query field values are grouped by method, host and path. Stable fields are candidates for review. A repeated value alone cannot establish that it identifies a person. The native inspector's Audit and compare window uses the same commands.

`export --format html --session ID` previews the policy. Add `--out report.html` to create a new file. JSON, JSONL, HAR and CSV are also available. Public exports omit bodies, headers, raw field values and routes by default. Metadata including timestamps, sizes, recognized field names and findings can still be identifying. Review before sharing. Only use `--keep-routes` with reviewed hosts and paths. `import FILE --format har` creates a fresh session. Public formats import metadata only and are lossy. Use only trusted inputs.

For portable full-fidelity local records, use `--format archive` with a separate strong TORWAECHTER_ARCHIVE_KEY environment variable for both export and import. The SQLCipher archive retains private data. Never share it as a public report.

`plugin FILE.wasm --session ID` invokes a Wasm export named analyze on up to 10,000 recent records. Inputs are HTTP status (i32), request and response bytes (i64 each) and parameter count (i32). The i32 result is a numeric score. Modules have no host imports, one 4 MiB memory, a bounded table and execution fuel limits.

## Local release checks

The primary target is the Apple Silicon development Mac. Use `scripts/verify-local.sh` for the release suite. The workflow on GitHub runs on pull requests, pushes to master and manual dispatch. Use `scripts/package-local.sh` to build an app bundle and ZIP in a fresh directory under `target/dist` — when `~/.config/torwaechter/release.env` is configured it automatically embeds the Network Extension, signs with Developer ID, and notarizes (use `WITH_EXTENSION=0` for an ad-hoc build without extension, or `SKIP_NOTARY=1` to skip notarization). The app uses its bundled CLI and needs no installer or admin rights for explicit proxy mode.

Run `python3 scripts/bench.py target/release/torwaechter` for loopback measurements. Run `cargo test --release --locked million_records -- --ignored --nocapture` for the larger temporary search dataset. Set MACOSX_DEPLOYMENT_TARGET to 15.0 and CARGO_TARGET_DIR to the checkout's target directory when invoking Cargo directly.

Use `text matches example` for indexed token search over the stored summary. Use `text contains example` for a substring scan including hydrated structured bodies. Serialized records larger than 16 KiB with bodies store those bodies in a separate AES-GCM envelope under an independent random key protected by SQLCipher. The bounded inspection limit still applies. The recorder accepts `--grpc-schema FILE` for a protobuf FileDescriptorSet with dependencies. Uncompressed gRPC envelopes on a known route expose message and populated field names only.

### Distribution configuration

For a Developer ID build set SIGN_IDENTITY explicitly, or run `scripts/setup-signing-wizard.sh` to configure Developer ID signing, notarization, and optional Network Extension provisioning profiles step by step. To package the extension also set WITH_EXTENSION=1, TEAM_ID, APP_PROFILE and FLOW_PROFILE to the matching team and provisioning files. Set NOTARY_PROFILE only when submitting to Apple is intended. This opt-in path uses the Keychain profile with notarytool, staples the accepted app and writes a separate archive. Verify installation on a clean Mac before distributing. The HEAD formula under Formula is for the CLI in a Homebrew tap with repository access.

### Operational limits

The GUI's named client presets select a policy at launch. They do not authenticate the connecting client. Shared filters are evaluated on the recording store. The app keeps saved filters and field-name preferences outside the encrypted database. Its trust file is removed on normal stop. Interrupted sessions may leave the public certificate on disk until manually removed. All signing keys for the proxy session are memory-only. Quit and remove the test client's trust setting after inspection.

Only use the proxy for software and accounts you are authorized to inspect. This tool cannot observe connections that never reach it. Protect local reports and database backups, especially when using developer mode. There is no background analytics or update service.
