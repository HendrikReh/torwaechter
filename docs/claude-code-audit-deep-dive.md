# Deep Dive: Monitoring & Auditing Claude Code for Mac with Torwächter and Hopper Reverse Toolkit

Modern AI coding tools on macOS are hybrid stacks: a JavaScript/TypeScript or compiled CLI frontend, an Electron shell (for desktop apps like Claude for Mac), native Mach-O binaries or `.node` N-API addons, and multiple outbound HTTPS endpoints (model APIs, feature flags, error reporters, and optional anti-fraud or fingerprinting beacons).

No single tool can audit all of those layers at once:

- A **network proxy** sees what crosses the wire, but cannot see local macOS system calls (`sysctl`, IOKit, Keychain, filesystem scans) or read payloads encrypted at the application layer before TLS.
- A **static binary disassembler** shows every native code path an app *can* execute, but cannot tell you which remote hosts were actually contacted, which runtime flags fired, or what JavaScript bundles sent over HTTPS.

Combining [**Torwächter**](https://hendrikreh.github.io/torwaechter/) (consent-based wire, socket, and offline privacy auditing) with macOS native runtime observers (`eslogger`, `fs_usage`) and [**Hopper Reverse Toolkit**](https://hendrikreh.github.io/hopper_reverse_toolkit/) (evidence-backed Apple Silicon Mach-O call, branch, function, and memory analysis in Hopper 6 + **Hopper Investigations**) closes that gap — **without disabling SIP, modifying system proxy settings, or installing a persistent root CA into macOS Keychain**.

---

## The 3-Layer Defensive Audit Stack

| Layer | Tool | What It Proves | Blind Spot Covered by Another Layer |
|---|---|---|---|
| **1. Wire & Socket Layer** | [**Torwächter**](https://hendrikreh.github.io/torwaechter/) (`v0.4.1`) | Outbound hosts, HTTP/HTTPS headers & payloads, 78-field Sift baseline, sensitive context (`t`/`u`/`rf`/`uu`/`ui`), high-entropy `opaque-payload` flags, opt-in CNAME cloaking chains, and direct-socket bypasses (`libproc` / Network Extension). | Cannot decrypt app-layer encrypted blobs, observe local OS queries before transmission, or detect proxy-aware suppression when `HTTP_PROXY` is set. |
| **2. Local Runtime OS Layer** | **`eslogger`**, **`fs_usage`**, **`log stream`** | Real-time child processes (`exec`), argv/env, opened files (`open`), IOKit opens (`iokit_open`), and local probes on signed Hardened Runtime apps (SIP intact). | Shows *what* OS resources were touched, not the high-level conditional logic or struct packing inside native binaries. |
| **3. Static Code & Binary Layer** | **Bundle / ASAR inspection** + [**Hopper Reverse Toolkit**](https://hendrikreh.github.io/hopper_reverse_toolkit/) (`v2.5.1`) | Exact ARM64/ARM64e imports, cross-references, branch conditions (`Explain This Branch`), call outcomes (`Explain This Call --compare-paths`), and struct/memory assembly (`Explain This Memory`) with byte-level citations verified against the binary. | Static analysis alone cannot see server-gated runtime behavior, pure JS/V8 logic (handled by bundle inspection), or RAM-only server-key-decrypted modules beyond their loader stub. |

---

## Phase 1: Wire, Beacon & Bypass Auditing with Torwächter

### 1.1 Choose the Right Capture Profile for Claude Code CLI vs. Claude for Mac

Launch **Torwächter** (`/Applications/Torwaechter.app`) and open **Set Up New App…** (or click **Setup Wizard**):

- **Claude Code CLI (Complete Privacy Audit — recommended):**
  - Uses **Forward MITM Proxy** (`HTTP_PROXY` / `HTTPS_PROXY` + `NODE_EXTRA_CA_CERTS=<ephemeral-24h-cert>`) targeting `api.anthropic.com`, `statsig.anthropic.com`, `o1158394.ingest.sentry.io`, and any discovered hosts.
  - Captures both core Messages API turns (with token counts, declared tools, invoked tools, and expandable system prompts) **and** sidecar telemetry/config/crash endpoints.
  - *Avoid relying solely on Quick API (`--reverse-upstream` / `ANTHROPIC_BASE_URL`) for privacy audits*: Quick API requires zero certificates, but sidecar hosts (`statsig`, `sentry`, tracking beacons) bypass `ANTHROPIC_BASE_URL`.
- **Claude for Mac (Electron Desktop App):**
  - Remember the **Chromium Keychain boundary** highlighted in Torwächter's Setup Wizard: `NODE_EXTRA_CA_CERTS` covers the Node.js main process, whereas Chromium renderer views verify against macOS `SecTrust`. Leave renderer hosts in **Safe Discovery Mode** (opaque tunnels) unless you explicitly opt into a temporary, scoped lab trust test and remove it immediately afterward.
  - Enable the optional notarized **Connection Monitor** (`FlowProvider` Network Extension) to automatically discover nested Electron/Chromium helper bundles and log TCP + UDP/QUIC connection starts by signing ID, build hash, and UID — even if a helper ignores `--proxy-server`.

### 1.2 Launch Scoped, Capture & Check for Proxy Bypasses

1. Start recording in Torwächter and launch Claude Code inside the **Scoped Terminal** (`⌘J`), **iTerm2**, or **Terminal.app** using the generated single-session command.
2. Reproduce a clean sequence: cold start → simple prompt → tool-using prompt → exit.
3. Watch two bypass indicators in **Overview**:
   - **Direct Socket Bypass Alert (`libproc` / `torwaechter sockets --app "Claude Code"`):** Flags outbound HTTPS (`443`), DNS (`53`), or non-loopback sockets opened outside `127.0.0.1`.
   - **Connection Monitor:** Confirms whether UDP/QUIC or nested helper binaries bypassed the explicit proxy.

### 1.3 Audit What Left the Mac in the 4-Tab Inspector & CLI

Inspect every non-API destination and run an offline audit:

```sh
torwaechter --db "$HOME/Library/Application Support/Torwaechter/torwaechter.db" \
  audit --session SESSION_ID
```

Look specifically for five high-signal indicators built into Torwächter `v0.4.1`:

1. **78-Field Fingerprinting Baseline & Host-Agnostic Cloaked Beacons:**
   - In **Traffic → Overview**, inspect the **78-Field Sift Baseline** matrix (green = retained, purple = redacted credential, dashed = absent, amber = newly added unexpected parameters).
   - Even if a vendor rotates the beacon hostname, Torwächter's offline heuristics still flag ≥5 distinctive Sift keys or ≥15-parameter tracking pixels.
2. **Sensitive Context on Tracker Beacons (`t`, `u`, `rf`, `uu`, `ui`):**
   - Look for the red **Sensitive Context on Tracker Beacon** card in **Overview** (and `sensitive_context_fields` in CLI `audit` JSON). It highlights whenever chat/page titles (`t`), full URLs (`u`), referrers (`rf`), or persistent user IDs (`uu` / `ui`) ride along inside a fingerprinting or telemetry beacon.
3. **Opt-In DNS & CNAME Cloaking Check:**
   - Open the **Trust** tab on any suspicious first-party subdomain (e.g., `s-cdn.*`, `a-cdn.*`, `metrics.*`) and click **Resolve CNAME**.
   - Torwächter performs **zero automatic DNS lookups**. When you opt in, it runs a single read-only lookup and highlights **Third-party CNAME delegation** whenever the final CNAME target belongs to a different registrable domain (e.g., `s-cdn.example.com → b-0.thirdparty-cdn.com`).
4. **High-Entropy `opaque-payload` Alerts:**
   - Any outbound `POST`/`PUT`/`PATCH` carrying high-entropy binary (≥256 B, ≥6.8 bits/B) or base64/hex JSON blobs (≥512 B, ≥5.4 bits/B) is flagged as `opaque-payload` with scalar `entropy_bits` and `opaque_blob_bytes` pills.
   - **This is your handoff trigger into Phases 2 and 3:** Torwächter has proved *where*, *when*, and *how many high-entropy bytes* left your Mac — now use local OS observation and Hopper Reverse Toolkit to find out *what built that payload*.
5. **Cross-Run Stability Diff (`Compare`):**
   - Capture two separate sessions (e.g., `"Baseline Run"` and `"Second Launch"`), rename them in the sidebar, and open **Compare → Sessions (A vs B)**. Query parameters marked `stable` across independent runs are prime candidates for persistent machine or user identifiers.

---

## Phase 2: Local Runtime OS Observation (SIP Intact)

Before jumping into disassembly, observe what the process touches locally on macOS without weakening SIP or Hardened Runtime:

### 2.1 Entitlements, Linked Frameworks & Imported Symbols

```sh
# 1. Inspect code signature & entitlements
codesign -d --entitlements - /path/to/target-binary-or-app

# 2. List linked Apple frameworks & dynamic libraries
otool -L /path/to/target-binary

# 3. Scan imported symbols for local OS fingerprinting / anti-analysis APIs
nm -u /path/to/target-binary | grep -Ei \
  'sysctl|IORegistry|IOHID|CGEvent|SecItem|proc_list|getenv|CFNetwork|SSL|CC_SHA|CCCrypt'
```

For Electron or Node-based builds, also inspect any bundled JavaScript (`app.asar`) and locate native `.node` addons or Mach-O helpers:

```sh
find /Applications/Claude.app -type f \( -name '*.node' -o -name '*.dylib' -o -perm -111 \)
```

### 2.2 Live Event Tracing with `eslogger` and `fs_usage`

Apple's built-in Endpoint Security CLI (`eslogger`, macOS 13+) works on signed, Hardened Runtime apps without disabling SIP (requires `sudo` and Full Disk Access for your terminal):

```sh
# Watch child processes, file opens, and IOKit client opens in real time
sudo eslogger exec open iokit_open get_task | \
  jq -c 'select(.process.executable.path | test("claude"; "i")) | {event: .event_type, proc: .process.executable.path, detail: .event}'
```

Pair this with `fs_usage` against the active PID during startup or right before a Torwächter-observed telemetry burst:

```sh
sudo fs_usage -w -f filesys <PID>
```

Watch specifically for:
- Unexpected reads of system hardware/UUID files, `/Applications` (installed security software inventory), browser profiles, or Keychain databases.
- Child processes spawned to query system state (e.g., `ioreg`, `system_profiler`, `sw_vers`, `scutil`, `sysctl`).
- Timing correlation: compare `eslogger` timestamps against Torwächter's `opaque-payload` or telemetry timestamps in **Overview** / **Live Traffic Log**.

---

## Phase 3: Static ARM64/ARM64e Binary Analysis with Hopper Reverse Toolkit

Whenever Phase 1 flags an `opaque-payload` endpoint, a suspected proxy-aware suppression branch, or a native Mach-O binary / `.node` addon with interesting `sysctl` / `IOKit` / `SecItem` / `getenv` imports from Phase 2, switch to **Hopper 6** + [**Hopper Reverse Toolkit**](https://hendrikreh.github.io/hopper_reverse_toolkit/).

### 3.1 Load the Apple Silicon Slice & Anchor on High-Signal Imports

1. Open the target Mach-O binary (or `.node` addon / helper) in **Hopper 6**, select the **arm64** or **arm64e** slice, and wait for background analysis to finish.
2. Navigate to the imports spotted in Phase 2 (`_sysctlbyname`, `_IORegistryEntryCreateCFProperty`, `_IOHIDManagerCreate`, `_SecItemCopyMatching`, `_proc_listpids`, `_getenv`) and inspect cross-references (xrefs) to every caller.
3. Also search string references for URL paths or header names observed in Torwächter (e.g., `/v1/ingest`, `/api/event_logging`, `HTTP_PROXY`, `HTTPS_PROXY`, `--proxy-server`, `x-stainless-`).

### 3.2 Answer Concrete Questions with Hopper Reverse Toolkit Scripts

Instead of manually tracing dozens of ARM64 basic blocks by hand, use Hopper Reverse Toolkit's evidence-backed commands directly from Hopper's **Scripts** menu (or CLI) and save structured reports into a dedicated **Hopper Investigations** workspace:

| Audit Question | Hopper Reverse Toolkit Command | What You Get |
|---|---|---|
| **"Does this function suppress telemetry when `HTTP_PROXY` is set?"** | Select the conditional branch after `_getenv("HTTP_PROXY")` → **Scripts → Explain This Branch** (`hopper_explain_branch.py <bin> <addr> --arch arm64 --out-json branch.json`) | Every reachable path from the comparison, the exact flag/register condition for each branch, and whether one branch skips the upload call. |
| **"What values can this probe/serializer return?"** | Select the call site (`bl`) → **Scripts → Explain This Call → Compare Paths…** (`hopper_explain_call.py <bin> <addr> --arch arm64 --compare-paths`) | Side-by-side table of candidate return values and the exact instruction/call chain producing each outcome. |
| **"Which struct fields get packed into the `opaque-payload` buffer?"** | Select a load/store feeding the serializer or cipher → **Scripts → Explain This Memory** (`hopper_explain_memory.py`) | Traces inherited struct offsets and field origins feeding the buffer before compression/encryption. |
| **"Where does this dynamic/indirect dispatch go?"** | Select an indirect `blr` / Swift witness / C++ vtable call → **Scripts → Explain This Call → Follow Dispatch…** | Resolves candidate implementations and lets you compare each destination before returning to the origin. |
| **"Did a crash or assertion happen inside a telemetry module?"** | **Hopper Investigations → File → Explain Crash Report…** | Maps `.ips` frames directly back to binary instructions and bytes, keeping OS-recorded facts separate from binary-confirmed evidence. |

### 3.3 Track Evidence Across App Updates with Hopper Investigations & MCP

1. **Preserve a Verifiable Audit Trail:** Open your saved JSON/Markdown reports in **Hopper Investigations.app**. Click **Verify Binary…** to bind slice identity, exact bytes, and findings to the inspected build, record analyst observations in **Notes**, and use **Export HTML** to share a clean, self-contained review (excluding private notes).
2. **Diff Across Releases:** When a new version of Claude Code or Claude Desktop ships, run **Compare** in Hopper Investigations against your prior saved report to spot newly added telemetry branches or changed conditions immediately, while using Torwächter's **Compare** view to diff the live wire behavior between versions.
3. **Optional Read-Only Agent Synthesis (Hopper MCP):** Connect Hopper Reverse Toolkit's read-only MCP server (`saved-only` mode on a dedicated investigation folder) to query your saved Hopper reports alongside Torwächter's sanitized `audit` JSON — keeping raw unredacted captures and private analyst notes cleanly separated.

---

## Knowing Where Even the Full Stack Stops

Honest auditing states its own limits clearly:

- **Runtime-decrypted, RAM-only modules:** If an application downloads or decrypts an executable payload strictly in memory using a server-supplied key, static Mach-O analysis in Hopper shows the **loader, key-exchange, and decryption stub** on disk — not the decrypted payload itself. Correlating Torwächter's wire capture (`opaque-payload` / download route) with `eslogger` and `vmmap` (anonymous executable mappings) flags the mechanism even when the inner payload is unavailable statically.
- **JavaScript / V8 layers:** Pure JS telemetry in Electron/Node runs inside V8 rather than native ARM64 instructions; audit `app.asar` / JS bundles directly rather than disassembling the V8 engine.
- **Consent & legality:** Only audit software, binaries, and accounts you own or are explicitly authorized to inspect, and always remove temporary lab certificates and restore client settings when finished.

---

## Links

- **Torwächter:** [Website](https://hendrikreh.github.io/torwaechter/) · [GitHub](https://github.com/HendrikReh/torwaechter) · [User Guide](user-guide.md)
- **Hopper Reverse Toolkit:** [Illustrated Guides](https://hendrikreh.github.io/hopper_reverse_toolkit/) · [GitHub](https://github.com/HendrikReh/hopper_reverse_toolkit) · [Hopper MCP Guide](https://hendrikreh.github.io/hopper_reverse_toolkit/hopper_mcp.html)
