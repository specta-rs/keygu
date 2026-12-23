# hardware-key

Hardware-held P-256 keys for DPoP: the Secure Enclave on macOS and TPM 2.0 on Windows and Linux.

- Keep the public API in `src/lib.rs`. Platform implementations live in `src/macos.rs`, `src/windows.rs`, `src/linux.rs` and `src/unsupported.rs`.
- `src/tpm.rs` is the shared TPM 2.0 framing and command layer. Its tests use a fake transport; the real-TPM test is ignored unless swtpm is listening on 127.0.0.1:2321.
- Private keys never leave hardware. Persisted state is only a reference that the same machine's hardware can use.
- Run `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings` and `cargo test --locked`. Windows and Linux TPM paths compile and run on their platforms in CI.
- Releases use crates.io trusted publishing; see `README.md` → "Releasing".
