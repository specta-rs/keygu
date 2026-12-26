<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo-light.svg" alt="keygu logo" width="150">
  </picture>

  <h1>keygu</h1>

  <p><strong>Hardware-held P-256 signing keys for Rust: the Secure Enclave on macOS and TPM 2.0 on Windows and Linux.</strong></p>

  <p>
    <a href="https://github.com/specta-rs/keygu/actions/workflows/ci.yml"><img src="https://github.com/specta-rs/keygu/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
    <a href="https://crates.io/crates/keygu"><img src="https://img.shields.io/crates/v/keygu?style=flat-square" alt="crates.io"></a>
    <a href="https://docs.rs/keygu"><img src="https://img.shields.io/badge/docs-latest-blue.svg?style=flat-square" alt="docs.rs"></a>
    <a href="LICENSE"><img src="https://img.shields.io/crates/l/keygu?style=flat-square" alt="MIT license"></a>
    <img src="https://img.shields.io/badge/MSRV-1.88-blue?style=flat-square" alt="MSRV 1.88">
  </p>
</div>

<br>

`keygu` creates an ECDSA P-256 key inside the machine's key hardware, gives you an opaque reference to store, and signs SHA-256 digests with it. The private key never leaves the hardware, so a stolen config file or credential store is useless on another machine. It was built for [DPoP](https://www.rfc-editor.org/rfc/rfc9449) proof-of-possession keys and works for any ES256 signature over a digest you compute.

```rust
let key = keygu::HardwareKey::create(&seed)?;     // in the Secure Enclave or TPM
store(key.protection().name(), key.reference());  // opaque, device-local bytes
let signature = key.sign_digest(&digest)?;        // raw low-s r || s, ES256-ready
```

## Why keygu

- **One small API on every platform.** Create, open, sign and delete behave the same on macOS, Windows and Linux. A key is a `Protection` plus a byte reference; no labels, app directories or keychain layout to manage.
- **Direct hardware backends.** Security.framework on macOS, the CNG Platform Crypto Provider on Windows, and TPM 2.0 commands written straight to `/dev/tpmrm0` on Linux.
- **No native build or runtime dependencies.** No TSS2 (`tss-esapi`/`libtss2`), D-Bus or Secret Service daemon, bindgen/libclang, Swift or Xcode. The only runtime Rust dependency besides the OS bindings is `p256`.
- **Cross-compiles from a stock Linux host.** macOS builds need only the macOS SDK (no `swiftc`), Windows builds work with `cargo-xwin`, and Linux builds (including aarch64) need no pkg-config libraries.
- **Signatures ready for JOSE.** Raw 64-byte `r || s` with a low `s`: exactly what ES256 in a JWS expects, with no DER decoding.
- **Silent.** Signing never shows a biometric or password prompt.
- **Hardware or nothing.** There is no silent software fallback. If the hardware is missing you get `Error::Unavailable` and choose what to do.

### Compared with `hardware-enclave` and `hw-signer`

| | `keygu` | [`hardware-enclave`](https://crates.io/crates/hardware-enclave) 0.2 | [`hw-signer`](https://crates.io/crates/hw-signer) 0.1.0-pre |
| --- | --- | --- | --- |
| macOS backend | Security.framework from Rust | Swift, compiled with `xcrun swiftc` | Swift shim, compiled with `xcrun swiftc` |
| Cross-compile macOS from Linux | Yes | No (needs Xcode) | Links fail (shim skipped) |
| Linux backend | TPM 2.0 over `/dev/tpmrm0` | Keyring by default; TPM opt-in | TPM via `tss-esapi` |
| Linux build needs | Nothing | `libtss2` and `dbus-1` dev packages | `libtss2` dev packages and libclang |
| Persistent keys | One `create`/`open`/`delete` API over an opaque reference | App name and label in its own storage layout | Per-backend lifecycle and storage |
| Signature output | Raw `r \|\| s`, low `s`, over your digest | DER over a message it hashes | Raw `r \|\| s`, low `s`, over your digest |
| Also does | Signing only | Encryption, memory protection, software fallback | Signing only |

Choose `hardware-enclave` if you want encryption or a software fallback and can build on macOS with Xcode. Choose `keygu` if you want a small signing-only API that builds anywhere.

### Limitations

- P-256 ECDSA signing only: no other curves, encryption, key agreement or key export.
- Hardware is required. There is no software fallback and no user-presence or biometric prompt.
- Keys can't be moved or backed up; a reference only works on the machine that created it.
- You hash the message; `sign_digest` takes a 32-byte SHA-256 digest.

## Platform support

| Platform | `Protection` | Backend | Requirements |
| --- | --- | --- | --- |
| macOS | `SecureEnclave` | Security.framework (`SecKeyCreateRandomKey`) | A Mac with a Secure Enclave (Apple silicon or T2) |
| Windows | `Tpm` | CNG Microsoft Platform Crypto Provider; the key is persisted in the TPM by name | TPM 2.0 enabled |
| Linux | `Tpm` | TPM 2.0 commands over the kernel resource manager `/dev/tpmrm0` | Read/write access to `/dev/tpmrm0`, usually by joining the `tss` group |
| Other | none | | `platform_protection()` returns `None`; creating or opening a key returns `Error::Unavailable` |

Minimum supported Rust version: 1.88.

## Installation

```sh
cargo add keygu
```

To verify signatures in Rust, also add `p256` (with the `ecdsa` feature) and `sha2`; use a CSPRNG such as `getrandom` for the seed.

## Quick start

```rust
use keygu::HardwareKey;
use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest as _, Sha256};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)?;
    let key = HardwareKey::create(&seed)?;

    let protection = key.protection();
    let reference = key.reference().to_vec();

    let digest: [u8; 32] = Sha256::digest(b"hello").into();
    let signature = key.sign_digest(&digest)?;

    let mut sec1 = vec![0x04];
    sec1.extend_from_slice(key.public_key());
    VerifyingKey::from_sec1_bytes(&sec1)?
        .verify_prehash(&digest, &Signature::from_slice(&signature)?)?;

    let reopened = HardwareKey::open(protection, &reference)?;
    assert_eq!(reopened.public_key(), key.public_key());

    keygu::delete(protection, &reference)?;
    Ok(())
}
```

## Lifecycle

1. **Create.** `HardwareKey::create(&seed)` makes a key. `seed` must be 32 fresh bytes from a CSPRNG for every key; never reuse one.
2. **Persist.** Store `key.reference()` verbatim with `key.protection()` (for example `protection.name()`, which is `"secure-enclave"` or `"tpm"`).
3. **Reopen.** `HardwareKey::open(protection, &reference)` returns the same key, on the same machine only.
4. **Sign and verify.** `key.sign_digest(&digest)` signs a SHA-256 digest; verify against `key.public_key()`.
5. **Delete.** `keygu::delete(protection, &reference)` retires the key. It succeeds if the key is already gone. Windows keeps keys in the TPM until deleted, so always call it.

## Examples

| Example | Shows |
| --- | --- |
| [`lifecycle`](examples/lifecycle.rs) | Create, sign, verify, reopen, sign again and delete. |
| [`capabilities`](examples/capabilities.rs) | Report this machine's key hardware and handle its absence. |
| [`persist`](examples/persist.rs) | Keep a key across runs by storing its reference in a file. |

```sh
cargo run --example capabilities
cargo run --example lifecycle
cargo run --example persist -- create key.bin
cargo run --example persist -- sign key.bin "hello"
cargo run --example persist -- delete key.bin
```

The examples exit with a message, not a panic, when the hardware is unavailable, and delete the keys they create.

## License

MIT