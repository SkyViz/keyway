# 0005. Post-quantum (quantum-safe) cryptography everywhere

Status: accepted (2026-12-11, your requirement)

> **Algorithms superseded in part (2026-12-11, decision 0006 D3-D5).** The RULE below still holds: everything is
> post-quantum hybrid. The concrete algorithms in the tables do not: Keyway uses **ML-KEM-1024 + ECDH P-384** (not
> ML-KEM-768 + X25519), **ML-DSA-65/87 + ECDSA P-384** (not Ed25519), no SLH-DSA yet (gap), and its own KWP/1 transport
> over TCP instead of WireGuard. The tables are kept as the original intent. Current profile: `kw-pq-hybrid-v1`
> ([PROTOCOL.md](../PROTOCOL.md)). Experimental, unaudited.

## Rule

Every channel and every stored secret in Keyway uses quantum-safe cryptography. Where the industry hasn't finished
moving (some signatures, public web certificates), Keyway uses **hybrid** constructions: a post-quantum algorithm
**and** a proven classical one, so breaking it requires breaking both. Nothing is negotiated down to classical-only
unless an admin explicitly allows a named legacy exception, and every such exception is visible in the console and
the audit log.

Why now: traffic recorded today can be decrypted later once large quantum computers exist ("harvest now, decrypt
later"). Remote-access traffic carries passwords, keys and admin sessions, so it is exactly what gets recorded.

## Crypto profile `pq-hybrid-v1` (the only default)

| Use | Algorithm | Standard |
|---|---|---|
| Key exchange, all channels | **ML-KEM-768 + X25519** hybrid | FIPS 203 + RFC 7748 |
| High-security profile (`pq-hybrid-high`) | ML-KEM-1024 + X25519 | FIPS 203 |
| Signatures (device, node signing, policy, grants, audit chain) | **ML-DSA-65 + Ed25519** hybrid (both must verify) | FIPS 204 + RFC 8032 |
| Long-lived roots (release signing root, org root, break-glass) | **SLH-DSA** (hash-based) + Ed25519 | FIPS 205 |
| Symmetric encryption | AES-256-GCM or ChaCha20-Poly1305 / XChaCha20-Poly1305 (256-bit keys) | quantum-safe at 256 bits |
| Hashing, KDF | SHA-384 / SHA3-256 / BLAKE2s-256, HKDF | |
| Passwords and stored secrets at rest | 256-bit keys, wrapped with ML-KEM-768 + X25519 to each recipient (TPM/Secure Enclave-sealed where available) | |

No RSA, no finite-field Diffie-Hellman, no ECDH-only, no 128-bit symmetric keys anywhere in the default profile.

## Per channel

| Channel | How it's quantum-safe |
|---|---|
| **Data plane (WireGuard tunnels, F2/F50)** | WireGuard's own handshake is classical, so every tunnel also runs a hybrid ML-KEM-768 + X25519 exchange (Rosenpass-style) whose result is installed as WireGuard's pre-shared key and rotated every 2 minutes. An attacker must break both. Tunnels without the PQ key are refused |
| **Control plane (clients, connectors, agents, relays ↔ control)** | TLS 1.3 with the `X25519MLKEM768` key-exchange group only; plus an inner session signed with hybrid ML-DSA keys pinned at enrollment |
| **Relay transports (UDP, TCP/443, WebSocket, QUIC)** | Carry only already-encrypted tunnel packets; their outer TLS/QUIC also uses `X25519MLKEM768` |
| **SSH gateways and agents** | Only `mlkem768x25519-sha256` (preferred) and `sntrup761x25519-sha512`; classical KEX disabled. SSH user/host certificates (F28) signed by a hybrid ML-DSA + Ed25519 CA (inner layer), Ed25519 for OpenSSH compatibility |
| **RDP, VNC, databases, web apps** | These protocols' own TLS is classical, so they only ever travel inside the PQ tunnel; the connector terminates them on the site's local network |
| **Web console in a browser** | Key exchange `X25519MLKEM768` (current Chrome, Edge, Firefox and Safari support it). Public web certificates are still classical-signed industry-wide, so console sign-in also binds a hybrid ML-DSA device key (no session is trusted on the certificate alone) |
| **Browser RDP/SSH (F32)** | Runs inside the console connection above, end-to-end to the connector with a PQ key exchange in WebAssembly |
| **Backups, recordings, audit logs (F30, F43, F55)** | XChaCha20-Poly1305 / AES-256-GCM; file keys wrapped with ML-KEM-768 + X25519; audit chain signed with hybrid ML-DSA |
| **Release signing (F54)** | SLH-DSA + Ed25519 for the root, ML-DSA-65 + Ed25519 for releases |
| **Mobile apps** | Same profile, using the platform's ML-KEM/ML-DSA where available, otherwise a bundled library (BoringSSL/BouncyCastle-class) |

## Crypto agility

- Every message and stored object carries an algorithm-suite ID (`pq-hybrid-v1`), so suites can be replaced (for
  example by a future NIST selection, or HQC as a second KEM) without a flag day.
- Suites are negotiated with downgrade protection: the chosen suite is included in the signed handshake transcript.
- Org policy `crypto.require_pq: true` (default) refuses any peer that can't do the profile, with a clear message
  naming the out-of-date component (F38).
- Libraries: Go standard library (`crypto/mlkem`, TLS `X25519MLKEM768`) and `golang.org/x/crypto/ssh` where they
  cover it; otherwise reviewed, audited implementations. Never hand-rolled.

## Consequences
- Old SSH clients that only know classical key exchange can't connect directly in the default profile; they use
  the Keyway client or the PQ tunnel instead (stock-tools support, F36, goes through the tunnel).
- Slightly bigger handshakes (ML-KEM-768 adds about 2.3 KB). Negligible for remote access.
- Re-checked at every milestone against NIST/IETF status and the libraries actually used.

## Gap noted in the existing WORKSTATION setup (2026-12-11)
The current gateway (Windows OpenSSH 9.5) offers only classical key exchange: an OpenSSH 10.6 client that offers
`mlkem768x25519-sha256` still ends up on `curve25519-sha256`. The phone apps (JSch, swift-nio-ssh) and Termius
are classical too. Keyway must not inherit this; see SETUP-LOG for the current setup.
