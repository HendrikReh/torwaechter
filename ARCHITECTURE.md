# How Torwächter handles traffic

The SwiftUI app starts the Rust CLI as a child process. The CLI is the only component that handles recording keys or writes the recording database. The native connection monitor is an optional, independent system extension.

## Recording

1. A local client chooses the explicit proxy on IPv4 loopback. HTTP requests require an absolute URL. An HTTPS CONNECT normally opens a byte tunnel.
2. The operator can opt into a list of exact HTTPS hostnames. A fresh 24-hour root signs a server certificate for those names before the listener starts. The signing key is dropped. A client must trust the public certificate for the session. The upstream connector verifies its own TLS peer independently.
3. Hyper polls frames in both directions. The proxy collects bounded inspection copies while forwarding the original frames. It discards hop-by-hop headers, rebuilds the upstream authority and lets each side negotiate protocol versions independently.
4. Policy evaluation runs on the inspection copy before persistence. Query fields retain order and multiplicity. Redaction is opt-in (`--redaction`, off by default) so local SQLCipher captures retain full headers, query values, and structured JSON/form bodies unless enabled. Metadata mode omits payloads and paths. When redaction is enabled, Audit mode summarizes structured body shape, Developer and Custom profiles mask sensitive credentials and non-allowlisted headers, and redaction remains heuristic.
5. The final request or response observer releases a shared pending exchange. A bounded queue delivers it to a single writer. A full or disconnected queue reports loss and the recording exits unsuccessfully. A hard crash can lose in-flight and queued exchanges. Ctrl-C or SIGTERM cancels active network tasks before draining queued data.
6. SQLCipher protects the recording database, indexes and per-database payload key. Large structured bodies are stored separately under authenticated encryption. Removal cascades to associated bodies. Quotas apply to serialized record sizes, excluding database overhead and indexes.

## Inspection

The CLI emits a JSON startup event and exposes completed exchanges as JSON lines. The desktop inspector reads the newest 250 matching exchanges. Saved filters and presets are preferences and must not contain secrets. A full-text phrase uses SQLite FTS5. Remaining conditions run over hydrated local records. The query language supports conjunction and one indexed phrase.

Analyzers produce inferences from routes and field names. They do not determine what a server actually does with a value. The optional Wasm interface accepts only numeric observations. The built-in rules never contact a remote service. Exports intentionally lose fidelity unless an encrypted archive is selected.

## Identity and trust

A proxy connection alone does not establish process identity. Named client presets configure the session. The optional Network Extension independently matches a selected binary's signing identifier, build hash and user ID. Uncertain identities are skipped. The provider reports a bounded in-memory view of connection starts and returns control to macOS. This does not route data into the proxy or prove that every network path was inspected.

The development app does not set system proxy or root trust, request Full Disk Access, install launch agents, or upload recordings. Provisioned system-extension builds require separate Apple entitlements, approval and lifecycle testing.
