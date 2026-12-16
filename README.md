# Coyote

Coyote is a zero-knowledge password manager core and headless CLI written in Rust. Phase 1 uses Argon2id, HKDF-SHA384, single-use AES-256-GCM subkeys, and a hybrid X25519 + ML-KEM-1024 (FIPS 203) identity.

## Build

```sh
cargo build --release -p vault-cli
```

The executable is `target/release/coyote`.

## Quick start

Create a vault and its secret key file:

```sh
./target/release/coyote init
```

The default paths are `coyote.vault` and `coyote.key`. The master password and key file are both required to unlock the vault; keep independent backups.

Add, list, inspect, update, and delete records:

```sh
./target/release/coyote add --title "Example" --username "alice"
./target/release/coyote list
./target/release/coyote get <UUID>
./target/release/coyote update <UUID> --title "Example" --username "alice-new"
./target/release/coyote delete <UUID>
```

All passwords are read interactively from the TTY. Coyote never accepts passwords or secret keys through command-line arguments or environment variables.

Rotate the master password without changing the hybrid identity:

```sh
./target/release/coyote rotate-password
```

Export an authenticated recipient public-key bundle:

```sh
./target/release/coyote export-pubkey --out recipient.json
```

Display the embedded Apache-2.0 attribution notice:

```sh
./target/release/coyote notice
```

Use `--vault <PATH>` and `--key-file <PATH>` to select non-default storage locations.

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release
```

## License and attribution

Coyote is licensed solely under [Apache License 2.0](LICENSE). The [NOTICE](NOTICE) contains mandatory attribution information and is embedded in the CLI binary. Redistribution must comply with Apache-2.0, including Sections 4(d) and 6.

Copyright 2026 Mashariq Khan and Coyote Contributors.
