# hardware-key

Hardware-held P-256 keys for DPoP: the macOS Secure Enclave and TPM 2.0 on Windows and Linux.

See [RATIONALE.md](RATIONALE.md) for why this crate exists alongside `hardware-enclave` and `hw-signer`.

A key never leaves the hardware. What is stored is a reference that only the same machine's hardware can use: the Secure Enclave's wrapped key on macOS, the CNG key name on Windows, and the primary key template's unique value on Linux. Signing never prompts.

## Platform support

| Platform | Protection | Notes |
| --- | --- | --- |
| macOS | `Protection::SecureEnclave` | Uses `SecKeyCreateRandomKey` with the Secure Enclave token. |
| Windows | `Protection::Tpm` | Uses the Microsoft Platform Crypto Provider through CNG and persists the key in the TPM. |
| Linux | `Protection::Tpm` | Uses `/dev/tpmrm0`; the process needs permission to use the device (often the `tss` group). |
| Other | None | `platform_protection()` returns `None` and creating or opening a key returns `Error::Unavailable`. |

## Usage

```rust
use hardware_key::HardwareKey;

fn example(seed: &[u8; 32], digest: &[u8; 32]) -> Result<(), hardware_key::Error> {
    let key = HardwareKey::create(seed)?;
    let reference = key.reference().to_vec();
    let signature = key.sign_digest(digest)?;

    let reopened = HardwareKey::open(key.protection(), &reference)?;
    assert_eq!(reopened.public_key(), key.public_key());

    hardware_key::delete(key.protection(), &reference)
}
```

`reference()` returns opaque bytes to persist. `open()` only works on the same machine and hardware that created the key. `public_key()` returns the affine coordinates `x || y` of the P-256 public key, and `sign_digest()` signs a SHA-256 digest as low-`s` ECDSA `r || s`.

## Testing

```bash
cargo test
```

The unit tests use a fake TPM transport on every platform. Two tests are ignored unless the matching hardware or emulator is available:

- `hardware_key_signs_reopens_and_verifies` needs this machine's Secure Enclave or TPM.
- `a_real_tpm_derives_the_same_key_and_signs` needs `swtpm` listening on `127.0.0.1:2321`.

## Releasing

Publishing to [crates.io](https://crates.io/crates/hardware-key) uses [crates.io trusted publishing](https://crates.io/docs/trusted-publishing): the `release` workflow exchanges its GitHub OIDC identity for a short-lived crates.io token, so no long-lived `CARGO_REGISTRY_TOKEN` is stored in this repository or in Actions secrets.

**One-time setup** — after the crate name is final and before the first automated release:

1. Publish the first version manually from your machine (trusted publishing cannot create a new crate), using a short-lived crates.io API token scoped to this crate, then revoke the token:

   ```bash
   cargo publish --locked
   ```

2. In crates.io under the crate's **Settings → Trusted Publishing**, add a GitHub publisher:

   | Field | Value |
   | --- | --- |
   | Owner | `specta-rs` |
   | Repository | `hardware-key` |
   | Workflow filename | `release.yml` |
   | Environment | `release` |

   If the repository or crate is renamed before the first publish, update `.github/workflows/release.yml` and this table to the final names.

3. Enable **Require trusted publishing for all new versions** in the crate's crates.io settings.
4. In the GitHub repository, create the `release` environment (**Settings → Environments**) and add required reviewers so publishing needs approval.

**Cutting a release:**

1. Bump `version` in `Cargo.toml` and `Cargo.lock`, then merge to `main`.
2. Tag the merge commit and push the tag:

   ```bash
   git tag v0.1.0
   git push origin v0.1.0
   ```

The `release` workflow verifies the tag matches the crate version, builds and tests on macOS, Linux and Windows, publishes the crate, and creates the GitHub release.

## License

MIT
