# Changelog

All notable changes to Torwächter are documented in this file.

## [0.4.2] - 2027-01-02

Read-only Local Binary Surface & `eslogger` handoff in the Setup Wizard, Network Extension protocol coverage (QUIC/DNS/TCP/UDP/uninspectable) with live extension status feedback, and green macOS 15 CI.

### Added
- **Local Binary Surface & Scoped `eslogger` Handoff (Wizard Step 2):** Added a read-only local binary inspection card (`BinarySurface.swift`) using `codesign`, `otool`, and `nm` to summarize entitlements, linked frameworks, and privacy/system symbols for any selected `.app` or CLI binary, plus a copyable scoped `eslogger` command for OS-level file/process auditing.
- **Network Extension Protocol Coverage (`FlowCoverage.swift`):** Classifies observed metadata-only flows into **QUIC** (UDP/443), **DNS** (UDP/TCP 53, DoT/DoQ 853), **TCP**, **UDP**, and **Uninspectable** while preserving available `remoteHostname` + port and bare IPv6 safety, displayed in **Connection Monitor** alongside an explicit 4-point **Observability Limitations** panel.
- **Inline System Extension Version Status & Action Feedback:** Connection Monitor now queries `OSSystemExtensionRequest.propertiesRequest` to show a live version/up-to-date pill (`Active · 0.4.2 (Up to date)` / `Update available` / `Awaiting approval`) and inline progress/result banners during activation, replacement, and deactivation.

### Fixed
- Fixed Swift 6.0 / macOS 15 SDK compatibility in `Sources/FlowProvider/main.swift` (`@preconcurrency import NetworkExtension` and `startProxy` completion handler sendability), `Sources/Torwaechter/Monitor.swift` (exhaustive `InstalledExtensionState` switch), and `tests/InspectorTests/InspectorUI.swift` (borderless unconstrained offscreen `NSWindow` for 1× headless CI displays).

## [0.4.1] - 2027-01-02

Tracker sensitive-context callouts, opt-in CNAME cloaking verification, and a deep-dive local OS & binary auditing guide pairing Torwächter with Hopper Reverse Toolkit.

### Added
- **Sensitive Context on Tracker Beacons (`sensitive_context_fields`):** `src/analysis.rs` now annotates `fingerprinting` and `telemetry` findings with `sensitive_context_fields` (field names only — never raw values) whenever query parameters carrying user/session context ride along on a tracker beacon: `t` (page/chat title), `u` (full URL), `rf` (HTTP referrer), `uu` (persistent user UUID), or `ui` (user/account ID). Displayed in **Detail Inspector → Overview** as a dedicated **Sensitive Context on Tracker Beacon** callout card.
- **Opt-In DNS & CNAME Cloaking Check:** Added a **DNS & CNAME Cloaking Check** card inside **Detail Inspector → Trust**. Performs **zero automatic DNS lookups**; when the user clicks **Resolve CNAME**, runs a single read-only `/usr/bin/dig` query for the validated hostname, renders the ordered CNAME chain, and flags third-party CNAME delegation when the target belongs to a different registrable domain.
- **Local OS & Binary Auditing Guide:** Added [docs/claude-code-audit-deep-dive.md](docs/claude-code-audit-deep-dive.md) and a **Going Beyond the Proxy** section in [docs/user-guide.md](docs/user-guide.md) and GitHub Pages showing how to pair Torwächter with macOS `eslogger`/`fs_usage` and [Hopper Reverse Toolkit](https://hendrikreh.github.io/hopper_reverse_toolkit/).

## [0.4.0] - 2027-01-02

Adversarial offline detection upgrades (high-entropy opaque payloads, JSON body-key rules, host-agnostic cloaked-beacon heuristics) and explicit proxy/TLS scope honesty across the Setup Wizard and Inspector.

### Added
- **High-Entropy Opaque Payload Detection (`opaque-payload`):** Computes bounded Shannon entropy (`entropy_bits`, up to 64 KiB) and blob size (`opaque_blob_bytes`) as strictly non-sensitive scalar metadata for opaque outbound `POST`/`PUT`/`PATCH` binary bodies (≥256 B) and pre-redaction base64/hex JSON blobs (≥512 B) — surfacing possible application-layer encrypted telemetry uploads even under `Audit + redaction`, while excluding benign media/archive/multipart uploads. Displayed in the inspector with rose `Opaque Payload` category badges and `Entropy` / `Opaque blob` evidence pills.
- **JSON Body-Key Rule Matching & Device Fingerprinting Heuristics:** Extended `src/analysis.rs` rules with optional `body_fields` and `body_minimum` matching flattened request JSON keys (preserved even under `Audit + redaction`), plus host-agnostic JSON-body device fingerprinting detection (`device_check_token`, `tpm_public_key`, `hardware_uuid`, `antivirus`, `proxy_config`, `keyboard_events`, `mouse_events`, etc.).
- **Host-Agnostic Cloaked-Beacon Heuristics:** Detects ≥5 distinctive (`len >= 3`) Sift baseline keys on any rotated/unmapped domain (with full 78-field diff) and ≥15-parameter tracking pixel/beacon routes on any host, deduplicated cleanly against exact rules via `findings_with_extra`.
- **Explicit Scope & Trust Honesty in macOS UI:**
  - **Chromium / Electron Keychain Trust Caveat** in App Setup Wizard Steps 2 & 4 clarifying `NODE_EXTRA_CA_CERTS` (Node main process) vs. macOS `SecTrust` Keychain (Chromium renderer).
  - **Quick API Mode Sidecar-Blindness Warning** in Steps 1, 3 & 4 clarifying that sidecar hosts bypass `ANTHROPIC_BASE_URL`, with one-click **Switch to Forward Proxy (Full Audit)**.
  - **Visibility & Scope Boundary** notices in **Overview**, **Detail Inspector (Trust)**, **Audit & Export**, and CLI `audit` scope metadata documenting network-layer boundaries, application-layer encryption, and proxy-aware suppression.

## [0.3.0] - 2027-01-02

Reimagined native macOS Pro workspace, ANSI & JSON syntax highlighting, persisted App Profiles, universal 5-step App Setup Wizard, and SQLCipher session management.

### Added
- **Unified Single-Window Pro macOS Workspace:** Consolidated **Overview**, **Traffic**, **Compare**, **Audit & Export**, and **Connection Monitor** into a single sidebar-driven window with calibrated Light & Dark Pro Instrument palettes (`Theme.swift`), tabular monospaced metrics, uncluttered top toolbar (crimson live `MM:SS` recording status pill, **Setup Wizard**, **Freeze/Resume**, `⌘J` Console Drawer, Inspector toggle, Pop-Out Inspector, Light/Dark theme toggle), and upgraded **Menu Bar Extra** with a **Record Profile** submenu.
- **Neutral Launch & Persisted App Profiles (`profiles.json`):** Torwächter now launches completely neutral with zero app fixation (`Idle · Nothing is being recorded yet`). Saved App Profiles persist under `~/Library/Application Support/Torwaechter/profiles.json` (`0600` permissions) and appear in the sidebar **Profiles** section with safe row click (opens **Record / Edit Profile**), explicit inline `▶` 1-click recording, and right-click **Start / Edit / Duplicate / Delete**.
- **Universal 5-Step App Setup Wizard:** Guides monitoring for any **macOS Application (`.app`)**, **CLI Tool or Command**, or **Generic Local Proxy** — plus optional **Starter Templates** (**Claude Code CLI — Complete Privacy Audit**, **Claude Code CLI — Quick API**, **Claude for Mac**). Performs read-only runtime preflight (auto-detecting Electron/Chromium `.app` bundles and non-invasive running state, CLI binary paths, loopback port availability, `iTerm2` & `Terminal.app`, and Network Extension status), defaults custom apps to **Safe Discovery Mode** (zero certs required), saves reusable profiles, and confirms live traffic on launch.
- **Opt-In Host Inspection Discovery:** Right-click any discovered host in **Overview** or **Traffic** to **Add Host to Profile** for explicit HTTPS inspection on subsequent runs.
- **ANSI & JSON Syntax Highlighting Engine (`SyntaxHighlighter.swift`):** Full ANSI SGR parser (16/256/24-bit RGB, bold/dim/italic/underline, semantic URL/proxy/log-level highlighting) and Xcode-calibrated Light & Dark JSON/SSE syntax highlighter with 1-based line numbers, in-payload search highlighting, and styled `[redacted]` / `[withheld]` sentinel pills.
- **Dual-Mode Colored Console Drawer (`⌘J`):** Resizable bottom drawer combining **Scoped Terminal** (live ANSI-colored PTY with search & plain copy) and **Live Traffic Log** (`tail -f`-style clickable color-coded stream synced to active scope with `All | Findings | Errors | API | Telemetry` filter pills).
- **4-Tab Syntax-Highlighted Detail Inspector:** Upgraded right inspector with **Overview** (upgraded LLM Summary card with model/tokens/tools + expandable System Prompt & Conversation Turns/Tool Calls preview, privacy inferences, 78-field Sift baseline grid, grouped fields), **Headers** (searchable Request/Response/Query tables with copy & sentinel pills), **JSON** (Request/Response/Full Record syntax-highlighted viewer), and **Trust** (process attribution, verbatim TLS/tunnel failure evidence, directional byte bar).
- **SQLCipher Session Rename & Delete:** Added encrypted `session_meta` labels (`torwaechter sessions`, `torwaechter rename <session> <label>`) and macOS sidebar/scope-chip/menu **Rename Session…**, **Clear Label**, and **Delete Session…** (with confirmation alert and active-recording protection). Friendly labels display across the sidebar, Compare pickers, and Audit & Export pickers.
- **Opt-In Redaction, Zero-Cert Reverse Proxy & Request Turn Diff:** Default local recording stores unredacted structured payloads in encrypted SQLCipher (`--redaction` opts into redaction; public exports remain sanitized by default), `--reverse-upstream` enables zero-cert `ANTHROPIC_BASE_URL` inspection, **Compare** adds **Request Turn Diff** mode, and `iTerm2` is supported alongside `Terminal.app` and the in-app Console.
- **Automatic Local Extension Packaging:** `scripts/package-local.sh` now auto-loads `~/.config/torwaechter/release.env` and embeds the Network Extension (+ notarizes) when configured, with `WITH_EXTENSION=0` and `SKIP_NOTARY=1` opt-outs.

## [0.2.0] - 2027-01-02

First signed and notarized Apple Silicon macOS release (`Torwächter.app` with bundled CLI and optional Network Extension).

### Added
- **App Traffic Visualizer & Dashboard:** Native Swift Charts **Visualize** tab with KPI summary strip (`Outgoing`, `Incoming`, `Visibility`, `Privacy Findings`), live in-flight byte counter pill, directional host flow chart, and mirrored bidirectional timeline with clickable finding and error markers.
- **Privilege-Free Direct-Socket Bypass Watcher:** New `torwaechter sockets` CLI subcommand powered by macOS `libproc` (`src/proc.rs`) to detect unproxied outbound HTTPS (443) and DNS (53) sockets opened by the watched app outside the loopback proxy.
- **Full-Session Statistics & Live Progress:** New `torwaechter stats` aggregation subcommand (`src/stats.rs`) and `record --live-progress` JSON streaming for active tunnels and SSE streams.
- **Visual Compare & 78-Field Fingerprinting Inspector:** **Compare** tab with session delta cards, newly contacted host filter pills, Swift Charts host delta graph, and route-grouped field stability badges (`stable`, `changed`, `added`, `removed`, `withheld`), plus a 3-tab detail inspector (**What Left** with collapsible 78-field Sift baseline grid, **Connection & Trust**, and **Raw JSON**).
- **Scoped Launcher & Embedded Console:** Record Setup sheet with presets (**Claude for Mac**, **Claude Code (CLI)**, and **Custom / Pick App…**), inline profile explanations, collapsible advanced proxy/HTTPS options, one-click launch command copy, and an in-app PTY-backed **Scoped Terminal** tab + resizable split drawer.
- **UX/UI Design System & Contextual Help:** Unified macOS 15 elevated card surfaces (`HelpComponents.swift`), Light & Dark theme toggle, 16 interactive `?` help popovers, 96 tooltips, guided empty states, and a 24-hour session certificate expiry warning banner.
- **About Dialog & Signing Wizard:** Native **About Torwächter** window with version, hardware/macOS/CLI details, stamped source commit, and one-click problem report copy (`AboutView.swift`), plus `scripts/setup-signing-wizard.sh` for repeatable Developer ID signing, notarization, and Network Extension provisioning setup.
- **Optional Network Extension (`FlowProvider`):** Activated `NETransparentProxyProvider` with `NEAppProxyUDPFlowHandling` for UDP/QUIC and DNS destination metadata, recursive nested helper app discovery (Chrome/Electron helpers), explicit `com.apple.application-identifier` / `com.apple.developer.team-identifier` / `com.apple.security.application-groups` entitlements, monotonic build version stamping in `scripts/embed-provider.sh`, and a one-click **Connection monitor** toolbar button.

### Security & Reliability
- Hardened proxy accept loop with 4096-connection semaphore (held across upgrades), HTTP/1 header and HTTP/2 keep-alive timeouts, and loop detection.
- Restricted permissions (`0600`) on existing SQLCipher recording databases and sidecars via race-free `O_NOFOLLOW`/`fchmod`.
- Wrapped ephemeral TLS root and leaf private keys in `zeroize::Zeroizing` without extra unzeroized copies.
- Validated scoped launch command ports, limited debug CLI fallback to `#if DEBUG` non-bundle builds, and surfaced writer queue loss counts in the UI.
- Unescaped embedded quotes in quoted filter values and added CI runs on pull requests and pushes.

## [0.1.0] - 2026-12-31

Initial local development candidate with the Rust loopback HTTP/HTTPS proxy CLI, SQLCipher storage with AES-GCM large-body envelopes, offline privacy rules, session diffing, sanitized exports, Wasm analysis plugins, and initial SwiftUI inspector.
