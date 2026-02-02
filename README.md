# SecureVault

SecureVault is a local-only CLI credential manager written in Rust. It stores a small key/value vault on your machine, encrypted at rest with a master password. The design is intentionally minimal and correctness-focused.

## What it does

- Creates a vault file under `~/.securevault/vault.json`
- Uses Argon2id to derive an encryption key from your master password
- Encrypts the entire vault using AES-256-GCM (authenticated encryption)
- Supports basic commands: init, set, get, list, delete, change-password

## Build

```bash
cargo build --release
```

## Usage

```bash
./target/release/securevault init
./target/release/securevault set github --value "ghp_***"
./target/release/securevault get github
./target/release/securevault list
./target/release/securevault delete github
./target/release/securevault change-password
```

If you omit `--value` when setting a key, SecureVault will prompt for the secret without echoing it.

## Notes

- The vault is local-only; there is no networking or sync.
- A wrong password or a corrupted vault file will fail decryption.
- File permissions are tightened on Unix systems (`0700` for the directory, `0600` for the vault).
