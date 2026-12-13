# 0001. Languages and core libraries

Status: **superseded by [0006](0006-panel-2026-12-11.md)** (2026-12-11): no Go toolchain could be installed, so v0.1 is C# 5 on .NET 10, BCL only. Kept for the record; Go may return later.

- **Go** for `keyway` (control plane + console server + relay), `keyway-connector`, `keyway-agent` and the CLI:
  single static binaries for Windows, Linux and macOS; mature WireGuard (`wireguard-go`), SSH (`x/crypto/ssh`) and
  QUIC libraries; the same choice as most projects in this space, so contributors know it.
- **TypeScript + React** for the web console (`console/`).
- **Kotlin** (Android) and **Swift** (iOS) for phones, starting from `../../../launcher/android` and `ios`.
- Desktop clients: Go core with a native shell per OS (starting from `../../../launcher/windows` and `mac`).
- **Browser RDP:** evaluate IronRDP (Rust, compiled to WebAssembly) and Apache Guacamole's `guacd`; both are
  permissively licensed. Decision at M3.
- **Policy:** YAML documents validated against a JSON Schema; conditions in CEL.
- **Storage:** SQLite by default, PostgreSQL for HA and hosted.

Reuse open-source building blocks for NAT traversal and relaying where licenses allow, instead of rebuilding them.

- **Cryptography:** quantum-safe profile `pq-hybrid-v1` everywhere (ML-KEM-768 + X25519, ML-DSA + Ed25519, SLH-DSA
  roots); prefer the Go standard library (`crypto/mlkem`, TLS `X25519MLKEM768`). See 0005.
