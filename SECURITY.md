# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately via email to `rex@easeos.com` or through GitHub Security Advisories — **do not open public issues for unpatched vulnerabilities**.

We aim to acknowledge reports within 48 hours and provide a remediation plan within 7 days.

## Security Architecture Guarantees

- **Zero-Panic Rust Data Plane**: Production code in `crates/` and `apps/matesec-cli/src/` enforces `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`.
- **Signed Policy Bundles**: Production rule bundles (`.tar.zst`) are signed with Ed25519 over canonical sorted SHA-256 digests and verified before atomic `ArcSwap` hot reload. Disable `--allow-unsigned` in production deployments.
- **Scoped Enrollment Tokens**: Edge node join tokens are stored as SHA-256 hashes with configurable TTL, max usage limits, and instant revocation.
- **SSRF Protection**: Both the Rust outbound guard and Go Hub provider probes enforce strict CWE-918 SSRF validation against loopback, link-local, metadata, and private IP ranges where applicable.
