# Changelog

All notable changes to Torwächter are documented in this file.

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
