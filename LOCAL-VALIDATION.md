# Local validation of 0.1.0

Test machine running macOS 27.3 on an Apple M4 Pro, 14 CPU cores and 64 GiB of RAM. The release executable is native arm64. Measurements use isolated synthetic data and a loopback origin. They do not measure Claude Desktop or real internet performance.

| Packaged CLI measurement | While building the search database | After indexing |
|---|---:|---:|
| Direct median HTTP | 0.441 ms | 0.365 ms |
| Proxied median HTTP | 0.813 ms | 0.672 ms |
| Difference of medians | 0.371 ms | 0.307 ms |
| 4 MiB response throughput | 1.48 Gbit/s | 5.93 Gbit/s |
| Open keep-alive sockets | 1,000 | 1,000 |
| Expected and recorded exchanges | 1,122 / 1,122 | 1,122 / 1,122 |
| Sampled recorder CPU before traffic | 0.0% | 0.0% |

Run `python3 scripts/bench.py PATH_TO_CLI`. This measures 100 short requests per path and 16 large responses after three warmups. It opens 1,000 clients sequentially and retains the connections. It does not measure a synchronized burst or long-term idle consumption. CPU sampling uses ps. The two runs show that other disk and CPU work can materially affect throughput.

The separate release search benchmark populated one million synthetic SQLCipher rows. An FTS5 token search returned 100 matching rows on each of 11 queries. Median elapsed time was 0.261 ms and the slowest was 16.807 ms. This measures a selective query in an already opened store. Unlocking, starting a process, arbitrary substring scans and rendering are excluded.

## Checks performed

- Rust formatting, release Clippy with warnings denied, eight Rust tests and the separate million-record test passed.
- Five Swift tests passed, including AppKit rendering, source scope checks and saved filter text.
- Nine packaged CLI tests passed covering HTTP forwarding, mixed HTTP versions, interrupted responses, compressed and oversized bodies, profile handling, trust boundaries, wrong keys and recovery after killing a test process.
- Report round trips, sanitized exports, comparisons and Wasm execution limits passed. A separate disposable Keychain-backed store reopened successfully and its test key was removed.
- The local ad hoc signed app passed codesign verification and a startup smoke check. The ZIP passed integrity testing.

## Remaining release boundaries

The optional Network Extension has compiled and passed selection logic tests. It was excluded from the local package because matching provisioning profiles were unavailable. Live installation and activation, third-party client coverage, Intel compatibility, Homebrew installation and notarized distribution remain unverified. No system trust settings changed and no live Claude Desktop capture was performed. The 78-field regression uses synthetic values. Treat this build as a local candidate.
