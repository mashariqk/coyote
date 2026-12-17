# Security Policy

## Supported Versions

Coyote is pre-1.0 software. Security fixes are provided for the latest `0.3.x` minor release and the current `main` branch. Older minor releases are not supported.

## Private Vulnerability Disclosure

Use [GitHub Private Vulnerability Reporting](https://github.com/mashariqk/coyote/security/advisories/new) for all suspected vulnerabilities. Do not open public GitHub issues for suspected cryptographic flaws, memory-safety defects, keyfile or YubiKey bypasses, authentication failures, or parser vulnerabilities.

Include reproduction steps, affected version and build edition, operating system, and whether hardware authentication is involved. Do not include real vaults, passwords, keyfiles, PINs, or other secrets in a report.

## Scope and Build-Edition Security Boundaries

`vault-core` forbids unsafe Rust and uses 16 KiB page-isolated RAM pinning, deterministic zeroization, single-use HKDF-SHA384 + AES-256-GCM subkeys, hybrid X25519 + ML-KEM-1024 identities, and 64-row quantized encrypted chaff. Its SQLite schema and adversarial tests enforce these boundaries.

Optional `vault-cli` build tiers have different parser and hardware dependencies:

- **Standard (`default = ["kdbx-import"]`):** Includes the pure-Rust KDBX migration parser stack and does not require C USB HID libraries.
- **Full Hardware (`--all-features` / `-fido2`):** Adds direct CTAP2 USB HID `hmac-secret` support through `hidapi` and `ring` in `vault-cli`.
- **Minimal Pure-Core (`--no-default-features`):** Removes both the `keepass` migration parser stack and `ctap-hid-fido2` (`hidapi` and `ring`).

A vulnerability in an optional parser or hardware dependency should identify the affected build edition. Disabling that feature removes the associated code path from the binary.

## Verification Before Execution

Download `SHA256SUMS.txt` and the selected archive from the same GitHub Release, then verify the checksum and build provenance:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify <ARCHIVE> -R mashariqk/coyote
```

On macOS, also verify the archive before clearing any Gatekeeper quarantine attribute. Never run a binary whose checksum or provenance verification fails.
