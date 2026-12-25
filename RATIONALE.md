# Why hardware-key is a separate crate

This crate is extracted from Mattrax's in-tree `mttx-hardware-key`. On
2026-12-25 we evaluated replacing it with the two closest crates.io options:
`hardware-enclave` 0.2.10 and `hw-signer` 0.1.0-pre.5 (source-identical to
0.1.0-pre.4, which was tested). Neither can replace it without regressing
supported platforms, builds or credential compatibility.

## Requirements taken from Mattrax

- Hardware-backed P-256 keys on macOS (Secure Enclave), Windows (TPM 2.0) and
  Linux (TPM 2.0), with software fallback when hardware is unavailable.
- Raw 64-byte low-`s` ES256 signatures over a caller-supplied digest.
  Signing is silent: no biometric or password prompt.
- Persisted state is only an opaque platform reference. Existing stored
  references must keep opening unless migrated.
- Release binaries are cross-compiled on Ubuntu: Linux x86_64/aarch64 with
  `cargo-zigbuild`, macOS x86_64/aarch64 with `cargo-zigbuild` and a
  downloaded macOS SDK (deployment target 13.0), and Windows x86_64 with
  `cargo-xwin`.
- CI and release jobs do not install TPM/dbus development libraries, Swift or
  Xcode. CI runs clippy and the workspace tests on a stock Ubuntu runner.

## hardware-enclave 0.2.10

- **macOS build needs Xcode on the build host.** Its `build.rs` invokes
  `/usr/bin/xcrun swiftc` whenever `signing` or `encryption` is enabled and
  hardcodes `-target arm64-apple-macos14.0` / `x86_64-apple-macos14.0`.
  That breaks Mattrax's Ubuntu cross-build of macOS binaries and raises the
  deployment target above Mattrax's 13.0.
- **Linux builds need system libraries even without TPM support.** On
  `linux` + `gnu`, enabling `signing` pulls `tss-esapi` (pkg-config
  `tss2-sys`, `tss2-esys`, `tss2-tctildr`, `tss2-mu` >= 2.4.6) and
  `keyring` with `sync-secret-service` -> `libdbus-sys` (pkg-config
  `dbus-1`). The CI/release jobs install none of those dev packages, and an
  aarch64 Linux cross-build cannot satisfy them with host pkg-config. A
  `cargo check --target x86_64-unknown-linux-gnu` from a macOS host failed in
  `libdbus-sys`'s pkg-config probe before reaching the TPM code.
- **Linux TPM is opt-in and still pays that cost.** Without `linux-tpm`,
  Linux uses the keyring software backend rather than TPM 2.0. With
  `linux-tpm`, the `tss-esapi` dependency is already present through
  `signing` regardless.
- **Minimal features do not compile on macOS.** `default-features = false,
  features = ["signing"]` fails because `app_storage/encryption.rs` references
  `SecureEnclaveEncryptor`, which is gated behind `encryption`. Using default
  features works but brings encryption and memory-protection subsystems,
  `aes-gcm`, `ciborium`, `toml`, `fs4` and a duplicate crypto stack
  (`p256` 0.13 / `sha2` 0.10 alongside the workspace's `p256` 0.14 / `sha2`
  0.11).
- **API and storage model differ.** Keys are addressed by app name plus a
  restricted label and stored in hardware-enclave's own directory/keychain
  layout (with an `-unsigned` app-name suffix for development builds).
  `sign` applies SHA-256 itself and returns DER without low-`s` normalization
  (we found no `normalize_s` in 0.2.10). Existing Mattrax hardware references
  cannot be reopened. Adopting it would require a label/reference mapping,
  DER-to-raw low-`s` conversion and credential migration.

A standalone spike on macOS succeeded once default features were enabled:
it generated a Secure Enclave key, signed, reopened from its config and
deleted the key. The blockers above prevent using it in Mattrax, not the
basic macOS signing path.

## hw-signer 0.1.0-pre.5

- **Pre-release and unaudited.** Its README marks it pre-release and not
  externally audited. Version 0.1.0-pre.5 has no source changes from the
  tested 0.1.0-pre.4 (only license/metadata files changed).
- **macOS Swift shim breaks cross-compilation.** `build.rs` compiles
  `swift/SecureEnclaveShim.swift` with `xcrun swiftc` only when the build host
  is macOS. Cross-compiling for macOS from Ubuntu silently skips the shim, so
  the Rust side compiles but the final link fails on missing `tpmse_*`
  symbols. Mattrax releases macOS binaries from Ubuntu.
- **Linux TPM needs bindgen plus system libraries.** The `tpm` feature
  depends on `tss-esapi` with `generate-bindings`, requiring `libclang`/`clang`
  for bindgen and pkg-config `libtss2` development headers/libraries
  (`tss2-esys`, `tss2-sys`, `tss2-tctildr`, `tss2-mu`). The CI/release jobs
  install none of these, and the aarch64 Linux cross-build cannot use host
  pkg-config. There is no Linux hardware backend without the `tpm` feature.
- **No unified persistent-key abstraction.** The `HardwareSigner` trait only
  exposes `public_key` and `sign_digest`. Backends have different lifecycle
  and storage models:
  - macOS `SecureEnclaveSigner` writes CryptoKit blobs under
    `~/Library/Application Support/tpm_sign/enclave` (or
    `TPM_SIGN_ENCLAVE_DIR`), keyed by label.
  - Linux `TpmSigner` requires an existing TPM storage parent handle (by
    default the SRK at `0x81000001`, or one the caller creates) and
    caller-managed persistence.
  - Windows `CngSigner` persists a CNG key by caller-supplied name and
    consumes `self` on `delete`.
  Replacing `mttx-hardware-key` would mean writing the same reference
  mapping, seed-to-label/name derivation, open/delete dispatch and credential
  migration logic around these types. That would not reduce net LOC and would
  still break existing hardware credentials.
- **The signature API is a good fit.** It returns raw low-`s` `Signature`
  over a prehashed digest and uses `p256` 0.14 / `sha2` 0.11, matching the
  workspace. The build, platform and persistence gaps still rule it out.
- Test note: in our macOS 27.3 environment, `SecureEnclaveSigner::create`
  returned OSStatus `-25308` / `AKSError=-536870174` ("unable to generate
  key"), while hardware-enclave 0.2.10 generated and used a Secure Enclave key.

## What this crate keeps

- macOS: Security.framework `SecKeyCreateRandomKey` / `SecKeyCreateSignature`
  directly, with no Swift bridge and no Xcode requirement; links through the
  macOS SDK already used by the cross-build.
- Windows: CNG Platform Crypto Provider through `windows-sys`, persisting a
  TPM-backed key by name.
- Linux: direct TPM 2.0 command framing over `/dev/tpmrm0`, deriving a
  primary key from a per-credential unique value. No `tss-esapi`, bindgen,
  `libtss2` or dbus dependency; the only runtime dependency is the existing
  device permission.
- Only `p256` at runtime, raw low-`s` `r || s` output over a caller digest,
  silent signing, and preserved opaque references for existing credentials.

Revisit an external dependency if one adds non-Swift macOS builds with a
macOS 13 deployment target, Linux TPM without system libraries/bindgen, and a
single cross-platform reference-based create/open/delete API.
