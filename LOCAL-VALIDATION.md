# Local validation (post-v0.4.1 / Apple Silicon)

Test machine running macOS 27.3 on an Apple M4 Pro, 14 CPU cores and 64 GiB of RAM. The release executable is native `arm64`. Measurements use isolated synthetic data and a loopback origin. They do not measure Claude Desktop or real internet performance.

| Packaged CLI measurement (`scripts/bench.py`) | Baseline (`0.1.0`, after indexing) | Latest (`df4f7dc` release build) | Target |
|---|---:|---:|---:|
| Direct median HTTP | 0.365 ms | 0.233 ms | — |
| Proxied median HTTP | 0.672 ms | 0.268 ms | — |
| Added median latency | 0.307 ms | 0.035 ms | < 2 ms |
| 4 MiB response throughput | 5.93 Gbit/s | 17.73 Gbit/s | >= 1 Gbit/s |
| Open keep-alive sockets | 1,000 | 1,000 | 1,000 |
| Expected and recorded exchanges | 1,122 / 1,122 | 1,122 / 1,122 | 0 silent loss |
| Sampled recorder CPU before traffic | 0.0% | 0.0% | < 1% |

Run `python3 scripts/bench.py target/release/torwaechter`. This measures 100 short requests per path and 16 large responses after three warmups. It opens 1,000 clients sequentially and retains the connections. It does not measure a synchronized burst or long-term idle consumption. CPU sampling uses `ps`.

The separate release search benchmark (`cargo test --release --locked million_records -- --ignored --nocapture`) populated one million synthetic SQLCipher rows. An FTS5 token search returned 100 matching rows on each of 11 queries: median elapsed time was **0.125 ms** (`125 µs`) and slowest was **1.486 ms** (`1486 µs`), well under the 200 ms target. This measures a selective query in an already opened store; unlocking, process startup, arbitrary substring scans, and UI rendering are excluded.

## Checks performed

- Full local release gate (`scripts/verify-local.sh`): Rust formatting, release Clippy (`-D warnings`), 46 Rust unit tests (plus the separate `million_records` benchmark), 69 Swift tests (AppKit/SwiftUI rendering, scope checks, protocol coverage classification, saved filters), plist/entitlement lint, 27 packaged CLI integration tests (`tests/record.py`), report/export/archive/Wasm tests (`tests/reports.py`), release builds (`cargo build --release --locked` and `swift build -c release`), and `git diff --check`.
- Signed, notarized, stapled, and Gatekeeper-accepted (`spctl --assess` → `Notarized Developer ID`) Apple Silicon builds with embedded `FlowProvider` system extension verified via `scripts/package-local.sh` (`~/.config/torwaechter/release.env`).

## Remaining release boundaries

- **Live protocol-coverage extension replacement (`torwaechter-1s7.3`):** The updated `FlowProvider` protocol-coverage classification (`QUIC`, `DNS`, `TCP`, `UDP`, `UNINSPECTABLE`) and `MonitoringView` observability-limitations UI pass unit and release-build checks; replacing the previously active `0.1.0` extension in `/Applications/Torwaechter.app` and confirming live `QUIC`/`DNS`/`TCP`/`UDP` refresh output requires installing the newly packaged `.app` and clicking **Activate extension** in macOS.
- **Distribution scope:** Builds target Apple Silicon (`arm64`) macOS 15+; Intel (`x86_64`) compatibility, live `brew install` of the `head`-only CLI formula (`Formula/torwaechter.rb`), and optional remote update checks remain outside the local verification scope. No system proxy or Keychain trust settings are ever modified.
