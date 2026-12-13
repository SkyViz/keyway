# Security policy

**Keyway 0.1.0-dev is experimental and has not been audited.** It uses standard post-quantum algorithms (ML-KEM,
ML-DSA) from the operating system's crypto library, but the protocol built around them ([docs/PROTOCOL.md](docs/PROTOCOL.md))
is new and has had no outside review. Don't use it to protect anything important yet. The known limitations are
listed in [docs/STATUS.md](docs/STATUS.md#known-security-limitations-read-before-trying-it).

Reporting: once the repository is public, use GitHub private vulnerability reporting (a security contact address
will be added before the first release). Please don't open public issues for security problems. The design-level
threat model is in [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md).
