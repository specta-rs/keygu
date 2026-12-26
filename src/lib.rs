//! Hardware-held P-256 signing keys: the Secure Enclave on macOS and TPM 2.0
//! on Windows and Linux.
//!
//! `keygu` creates an ECDSA P-256 key inside the machine's key hardware, hands
//! you an opaque reference to persist, and signs SHA-256 digests with it. The
//! private key never leaves the hardware, so a copied credential store is
//! useless on any other machine. It was built for [DPoP] proof-of-possession
//! keys, but works for any ES256 signature over a digest you compute.
//!
//! # Why `keygu`
//!
//! - **One small API on every platform.** [`HardwareKey::create`],
//!   [`HardwareKey::open`], [`HardwareKey::sign_digest`] and [`delete`] behave
//!   the same on macOS, Windows and Linux.
//! - **Direct hardware backends.** Security.framework on macOS, the CNG
//!   Platform Crypto Provider on Windows, and TPM 2.0 commands written straight
//!   to `/dev/tpmrm0` on Linux. No TSS2 libraries, D-Bus, keyring daemons,
//!   bindgen, Swift or Xcode are needed to build or run it, so it
//!   cross-compiles from a stock Linux host.
//! - **Signatures ready for JOSE.** Signatures are raw 64-byte `r || s` with a
//!   low `s`, exactly what ES256 in a JWS expects.
//! - **Silent.** Signing never shows a biometric or password prompt.
//! - **Hardware or nothing.** There is no software fallback. If the hardware is
//!   missing you get [`Error::Unavailable`] and decide what to do yourself.
//!
//! # Platforms
//!
//! | Platform | [`Protection`] | Backend | Requirements |
//! | --- | --- | --- | --- |
//! | macOS | [`Protection::SecureEnclave`] | Security.framework (`SecKeyCreateRandomKey`) | A Mac with a Secure Enclave (Apple silicon or T2) |
//! | Windows | [`Protection::Tpm`] | CNG Microsoft Platform Crypto Provider | TPM 2.0 enabled |
//! | Linux | [`Protection::Tpm`] | TPM 2.0 commands over `/dev/tpmrm0` | Read/write access to `/dev/tpmrm0` (often the `tss` group) |
//! | Anything else | none | | [`platform_protection`] returns `None`; creating or opening a key returns [`Error::Unavailable`] |
//!
//! # Quick start
//!
//! Create a key, persist its reference, sign a digest and verify the signature
//! with the [`p256`](https://docs.rs/p256) crate:
//!
//! ```no_run
//! use keygu::HardwareKey;
//! use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
//! use p256::ecdsa::{Signature, VerifyingKey};
//! use sha2::{Digest as _, Sha256};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut seed = [0u8; 32];
//! getrandom::fill(&mut seed)?;
//! let key = HardwareKey::create(&seed)?;
//!
//! let protection = key.protection();
//! let reference = key.reference().to_vec();
//!
//! let digest: [u8; 32] = Sha256::digest(b"hello").into();
//! let signature = key.sign_digest(&digest)?;
//!
//! let mut sec1 = vec![0x04];
//! sec1.extend_from_slice(key.public_key());
//! VerifyingKey::from_sec1_bytes(&sec1)?
//!     .verify_prehash(&digest, &Signature::from_slice(&signature)?)?;
//!
//! let reopened = HardwareKey::open(protection, &reference)?;
//! assert_eq!(reopened.public_key(), key.public_key());
//!
//! keygu::delete(protection, &reference)?;
//! # Ok(())
//! # }
//! ```
//!
//! # Lifecycle
//!
//! 1. [`HardwareKey::create`] makes a key from 32 bytes of fresh randomness.
//! 2. Persist [`HardwareKey::reference`] verbatim, together with
//!    [`HardwareKey::protection`] (for example as [`Protection::name`]).
//! 3. Later, [`HardwareKey::open`] the stored reference on the same machine.
//! 4. [`HardwareKey::sign_digest`] signs; verify with [`HardwareKey::public_key`].
//! 5. [`delete`] the key when the credential is retired.
//!
//! # References
//!
//! A reference is opaque, device-local bytes. Store them exactly as returned
//! and do not parse them, inspect them or rely on their length or format, which
//! differs per platform and may change. A reference only reopens on the
//! machine, and with the hardware, that created it; elsewhere [`HardwareKey::open`]
//! fails. Anyone who has the reference and can use this machine's key hardware
//! as the same user can sign with the key, so protect it like the access the key
//! grants.
//!
//! # Signatures and public keys
//!
//! - [`HardwareKey::sign_digest`] takes a 32-byte SHA-256 digest you compute;
//!   it does not hash. It returns ECDSA `r || s`, 32 big-endian bytes each,
//!   normalised to low `s`.
//! - [`HardwareKey::public_key`] returns the uncompressed point's `x || y`,
//!   32 big-endian bytes each, without the SEC1 `0x04` prefix. Prepend `0x04`
//!   for SEC1, or base64url each half for a JWK's `x` and `y`.
//!
//! # Security
//!
//! - The private key never leaves the Secure Enclave or TPM and cannot be
//!   exported. Hardware protects the key from being copied to another machine,
//!   not from use by code running as the same user.
//! - Signing is silent: there is no biometric, password, PIN or user-presence
//!   check. Authenticate and authorise callers in your application before
//!   asking for a signature.
//! - A reference is device-local but bearer-like: anyone who has it and can
//!   use this machine's hardware as the same user can sign with the key.
//!   Store and log it with the same care as a credential.
//! - [`HardwareKey::create`] requires fresh CSPRNG seed bytes for every key;
//!   on Linux the seed is what the TPM derives the key from.
//! - There is no software fallback: missing or unusable hardware returns
//!   [`Error::Unavailable`] instead of silently weakening to a software key.
//!
//! # Errors
//!
//! Every fallible call returns [`Error`]. [`Error::Unavailable`] means this
//! machine has no usable key hardware or this process may not use it;
//! [`Error::Failed`] means the hardware is there but refused the operation.
//! Messages are for people and are not a stable format.
//!
//! # Examples
//!
//! The repository's [`examples`] directory has runnable programs:
//!
//! - [`lifecycle`]: create, sign, verify, reopen and delete a key.
//! - [`capabilities`]: report this machine's key hardware and handle its absence.
//! - [`persist`]: keep a key across runs by storing its reference in a file.
//!
//! [DPoP]: https://www.rfc-editor.org/rfc/rfc9449
//! [`examples`]: https://github.com/specta-rs/keygu/tree/main/examples
//! [`lifecycle`]: https://github.com/specta-rs/keygu/blob/main/examples/lifecycle.rs
//! [`capabilities`]: https://github.com/specta-rs/keygu/blob/main/examples/capabilities.rs
//! [`persist`]: https://github.com/specta-rs/keygu/blob/main/examples/persist.rs
#![cfg_attr(
    docsrs,
    doc(
        html_logo_url = "https://github.com/specta-rs/keygu/raw/main/assets/logo-light.svg",
        html_favicon_url = "https://github.com/specta-rs/keygu/raw/main/assets/logo-light.svg"
    )
)]

use std::fmt;

use p256::ecdsa::Signature;

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos;
#[cfg(target_os = "macos")]
use macos as platform;

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;
#[cfg(windows)]
use windows as platform;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as platform;

#[cfg(any(target_os = "linux", test))]
mod tpm;

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod unsupported;
#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
use unsupported as platform;

/// The kind of hardware that holds a key.
///
/// Store it next to a key's reference so the key can be reopened with
/// [`HardwareKey::open`]. [`Protection::name`] gives a stable string for that.
///
/// This enum is `#[non_exhaustive]`: more kinds of hardware may be added, so
/// a `match` outside this crate needs a wildcard arm.
///
/// ```
/// use keygu::Protection;
///
/// fn describe(protection: Protection) -> &'static str {
///     match protection {
///         Protection::SecureEnclave => "Apple Secure Enclave",
///         Protection::Tpm => "TPM 2.0",
///         _ => "other key hardware",
///     }
/// }
/// # assert_eq!(describe(Protection::Tpm), "TPM 2.0");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Protection {
    /// The Secure Enclave of a Mac, used through Security.framework.
    SecureEnclave,
    /// A TPM 2.0: through the CNG Platform Crypto Provider on Windows, and
    /// through `/dev/tpmrm0` on Linux.
    Tpm,
}

impl Protection {
    /// A stable, lowercase identifier: `"secure-enclave"` or `"tpm"`.
    ///
    /// Suitable for persisting alongside a key's reference. To read it back,
    /// compare against the names of the variants you support:
    ///
    /// ```
    /// use keygu::Protection;
    ///
    /// fn parse(name: &str) -> Option<Protection> {
    ///     [Protection::SecureEnclave, Protection::Tpm]
    ///         .into_iter()
    ///         .find(|protection| protection.name() == name)
    /// }
    ///
    /// assert_eq!(parse(Protection::Tpm.name()), Some(Protection::Tpm));
    /// assert_eq!(Protection::SecureEnclave.name(), "secure-enclave");
    /// ```
    pub fn name(self) -> &'static str {
        match self {
            Self::SecureEnclave => "secure-enclave",
            Self::Tpm => "tpm",
        }
    }
}

/// The hardware this platform uses for keys, or `None` if `keygu` has no
/// backend for it.
///
/// This is decided at compile time from the target OS: `Some(SecureEnclave)`
/// on macOS, `Some(Tpm)` on Windows and Linux, and `None` elsewhere. It does
/// not probe the machine, so `Some` does not promise the hardware is present or
/// usable; [`HardwareKey::create`] is the real test and returns
/// [`Error::Unavailable`] when it isn't.
///
/// ```
/// match keygu::platform_protection() {
///     Some(protection) => println!("keys would be held by: {}", protection.name()),
///     None => println!("no key hardware backend for this platform"),
/// }
/// ```
pub fn platform_protection() -> Option<Protection> {
    platform::PROTECTION
}

/// Why a key operation failed.
///
/// The message inside each variant describes the failure for people; it is not
/// a stable format. [`Display`](fmt::Display) prints just the message.
///
/// This enum is `#[non_exhaustive]`: a `match` outside this crate needs a
/// wildcard arm.
///
/// ```no_run
/// # let seed = [0u8; 32];
/// match keygu::HardwareKey::create(&seed) {
///     Ok(key) => println!("created a {} key", key.protection().name()),
///     Err(keygu::Error::Unavailable(message)) => eprintln!("no key hardware: {message}"),
///     Err(error) => eprintln!("the hardware failed: {error}"),
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The machine has no usable key hardware, or this process may not use it.
    ///
    /// Returned on unsupported platforms, when the Secure Enclave or TPM is
    /// missing or disabled, when the process lacks permission (for example to
    /// open `/dev/tpmrm0` on Linux), and by [`HardwareKey::open`] for a
    /// [`Protection`] this machine doesn't have. [`HardwareKey::create`]
    /// reports most hardware failures this way.
    Unavailable(String),
    /// The hardware is present but refused an operation on a key.
    ///
    /// For example, a reference that is malformed, comes from another machine
    /// or names a deleted key, or a signing request the hardware rejected.
    Failed(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(message) | Self::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {}

/// An ECDSA P-256 key held by the machine's key hardware.
///
/// The private key never leaves the Secure Enclave or TPM; this value is a
/// handle to it plus the key's public key and reference. Get one with
/// [`HardwareKey::create`] or [`HardwareKey::open`]. Dropping it releases the
/// handle but keeps the key; use [`delete`] to remove the key.
///
/// # Security
///
/// Hardware prevents the private key from being exported or copied to another
/// machine; it does not check user presence or stop code running as the same
/// user from signing. Keep the reference private and authenticate callers in
/// your application.
///
/// The [`Debug`](fmt::Debug) output shows only the [`Protection`]; it omits the
/// reference and public key so they don't end up in logs.
///
/// ```no_run
/// use keygu::HardwareKey;
/// use sha2::{Digest as _, Sha256};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut seed = [0u8; 32];
/// getrandom::fill(&mut seed)?;
/// let key = HardwareKey::create(&seed)?;
/// println!("{key:?}");
///
/// let signature = key.sign_digest(&Sha256::digest(b"payload").into())?;
/// assert_eq!(signature.len(), 64);
///
/// keygu::delete(key.protection(), key.reference())?;
/// # Ok(())
/// # }
/// ```
pub struct HardwareKey {
    key: platform::Key,
    protection: Protection,
    reference: Vec<u8>,
    public: [u8; 64],
}

/// Shows only the key's [`Protection`]; the reference and public key are
/// omitted.
impl fmt::Debug for HardwareKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HardwareKey")
            .field("protection", &self.protection)
            .finish_non_exhaustive()
    }
}

pub(crate) struct Created {
    pub key: platform::Key,
    pub reference: Vec<u8>,
    pub public: [u8; 64],
}

impl HardwareKey {
    /// Creates a new key in this machine's key hardware.
    ///
    /// On Windows the key is persisted in the TPM until [`delete`]d; on macOS
    /// and Linux nothing is stored in the hardware and the reference alone
    /// identifies the key.
    ///
    /// # Security
    ///
    /// `seed` must be 32 bytes from a cryptographically secure random source,
    /// fresh for every key: never reuse a seed or derive it from guessable
    /// data. Depending on the platform it is ignored (macOS), names the
    /// persisted key (Windows), or is the value the TPM derives the key from
    /// (Linux), so a reused seed can collide with or reproduce another key.
    ///
    /// # Errors
    ///
    /// [`Error::Unavailable`] if this platform has no backend, the hardware is
    /// missing or disabled, this process may not use it, or the hardware could
    /// not create the key.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use keygu::{Error, HardwareKey};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut seed = [0u8; 32];
    /// getrandom::fill(&mut seed)?;
    /// let key = match HardwareKey::create(&seed) {
    ///     Ok(key) => key,
    ///     Err(Error::Unavailable(message)) => {
    ///         eprintln!("this machine can't hold hardware keys: {message}");
    ///         return Ok(());
    ///     }
    ///     Err(error) => return Err(error.into()),
    /// };
    /// println!("created a {} key", key.protection().name());
    /// keygu::delete(key.protection(), key.reference())?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn create(seed: &[u8; 32]) -> Result<Self, Error> {
        let protection = platform::PROTECTION.ok_or_else(no_hardware)?;
        let created = platform::create(seed)?;
        Ok(Self {
            key: created.key,
            protection,
            reference: created.reference,
            public: created.public,
        })
    }

    /// Reopens a key from the [`Protection`] and reference saved after
    /// [`HardwareKey::create`].
    ///
    /// `reference` must be the bytes [`HardwareKey::reference`] returned,
    /// unchanged. It only opens on the machine, and with the hardware, that
    /// created the key. The reopened key has the same public key and reference.
    ///
    /// # Security
    ///
    /// Opening does not authenticate the caller and performs no user-presence
    /// check. Treat the reference as untrusted input: malformed bytes fail with
    /// [`Error::Failed`]. A reference that works grants signing ability to
    /// anyone who can use this machine's hardware as the same user.
    ///
    /// # Errors
    ///
    /// [`Error::Unavailable`] if this machine doesn't have `protection` or
    /// can't use it. [`Error::Failed`] if the reference is malformed, came from
    /// another machine, or names a key that was deleted. Some platforms report
    /// a hardware or permission problem found while reopening as
    /// [`Error::Failed`] too.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use keygu::{HardwareKey, Protection};
    ///
    /// fn sign_with_stored(
    ///     protection: Protection,
    ///     reference: &[u8],
    ///     digest: &[u8; 32],
    /// ) -> Result<[u8; 64], keygu::Error> {
    ///     let key = HardwareKey::open(protection, reference)?;
    ///     key.sign_digest(digest)
    /// }
    /// ```
    pub fn open(protection: Protection, reference: &[u8]) -> Result<Self, Error> {
        if platform::PROTECTION != Some(protection) {
            return Err(Error::Unavailable(format!(
                "this key is held by a {} key store, which this machine doesn't have",
                protection.name()
            )));
        }
        let created = platform::open(reference)?;
        Ok(Self {
            key: created.key,
            protection,
            reference: created.reference,
            public: created.public,
        })
    }

    /// The hardware that holds this key. Persist it with the reference; it
    /// is the first argument to [`HardwareKey::open`] and [`delete`].
    pub fn protection(&self) -> Protection {
        self.protection
    }

    /// The opaque, device-local bytes to persist so the key can be reopened
    /// with [`HardwareKey::open`] and removed with [`delete`].
    ///
    /// Store them verbatim. Don't parse or inspect them, and don't rely on
    /// their length or format: both differ per platform and may change.
    ///
    /// # Security
    ///
    /// A reference is useless off this machine, but it is bearer-like on it:
    /// anyone who holds it and can use this machine's key hardware as the same
    /// user can sign with the key. Store and log it with the same care as the
    /// credential the key protects.
    pub fn reference(&self) -> &[u8] {
        &self.reference
    }

    /// The public key as the affine coordinates `x || y`, each 32 big-endian
    /// bytes.
    ///
    /// There is no SEC1 `0x04` prefix. Prepend it for an uncompressed SEC1
    /// point, or base64url-encode each half for a JWK's `x` and `y`:
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let key = keygu::HardwareKey::create(&[0; 32])?;
    /// let (x, y) = key.public_key().split_at(32);
    /// let mut sec1 = vec![0x04];
    /// sec1.extend_from_slice(key.public_key());
    /// let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)?;
    /// # let _ = (x, y, verifying);
    /// # Ok(())
    /// # }
    /// ```
    pub fn public_key(&self) -> &[u8; 64] {
        &self.public
    }

    /// Signs a SHA-256 digest, returning the ECDSA signature `r || s` with a
    /// low `s`, each 32 big-endian bytes.
    ///
    /// `digest` is the hash itself; this method does not hash it again. The
    /// signature is the ES256 encoding JWS uses, and it verifies against
    /// [`HardwareKey::public_key`] with any P-256 ECDSA verifier that accepts a
    /// prehashed message.
    ///
    /// # Security
    ///
    /// Signing is silent: there is no biometric, PIN, password or touch
    /// confirmation. Any code running as the same user with this handle can
    /// ask for a signature, so authenticate and authorise the request before
    /// calling this. `digest` is signed as given; this method does not hash or
    /// check it, and signing an attacker-chosen digest can authorise actions
    /// you did not intend.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] if the hardware refuses to sign or returns a malformed
    /// signature.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
    /// use p256::ecdsa::{Signature, VerifyingKey};
    /// use sha2::{Digest as _, Sha256};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let key = keygu::HardwareKey::create(&[0; 32])?;
    /// let digest: [u8; 32] = Sha256::digest(b"header.payload").into();
    /// let signature = Signature::from_slice(&key.sign_digest(&digest)?)?;
    /// assert_eq!(signature.normalize_s(), signature);
    ///
    /// let mut sec1 = vec![0x04];
    /// sec1.extend_from_slice(key.public_key());
    /// VerifyingKey::from_sec1_bytes(&sec1)?.verify_prehash(&digest, &signature)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn sign_digest(&self, digest: &[u8; 32]) -> Result<[u8; 64], Error> {
        self.key.sign(digest)
    }
}

/// Deletes the key that `protection` and `reference` name.
///
/// Call it when a credential is retired; afterwards [`HardwareKey::open`] can
/// no longer use the reference. It is idempotent: deleting a key that is
/// already gone succeeds, as does deleting on hardware that keeps no per-key
/// state (macOS and Linux, where forgetting the reference is enough) or with
/// a `protection` this machine doesn't have. Only Windows keeps the key in
/// the TPM until it is deleted, so call `delete` on every platform.
///
/// Any open [`HardwareKey`] for the key should be dropped first.
///
/// # Security
///
/// Deletion is irreversible. After it succeeds the reference cannot be
/// reopened or recovered; existing signatures remain verifiable with the
/// public key. On Windows, failure to delete leaves the key persisted in the
/// TPM.
///
/// # Errors
///
/// [`Error::Failed`] if the reference is malformed or the hardware refuses to
/// delete the key. [`Error::Unavailable`] if the hardware that holds it can't
/// be reached.
///
/// # Examples
///
/// ```no_run
/// use keygu::Protection;
///
/// fn retire(protection: Protection, reference: &[u8]) -> Result<(), keygu::Error> {
///     keygu::delete(protection, reference)?;
///     keygu::delete(protection, reference)
/// }
/// ```
pub fn delete(protection: Protection, reference: &[u8]) -> Result<(), Error> {
    if platform::PROTECTION != Some(protection) {
        return Ok(());
    }
    platform::delete(reference)
}

fn no_hardware() -> Error {
    Error::Unavailable("this platform has no supported key hardware".to_owned())
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) fn signature_from_der(der: &[u8]) -> Result<[u8; 64], Error> {
    let signature = Signature::from_der(der).map_err(|error| {
        Error::Failed(format!("the hardware returned a bad signature: {error}"))
    })?;
    Ok(low_s(signature))
}

#[cfg_attr(not(any(windows, target_os = "linux", test)), allow(dead_code))]
pub(crate) fn signature_from_scalars(r: &[u8; 32], s: &[u8; 32]) -> Result<[u8; 64], Error> {
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(r);
    raw[32..].copy_from_slice(s);
    let signature = Signature::from_slice(&raw).map_err(|error| {
        Error::Failed(format!("the hardware returned a bad signature: {error}"))
    })?;
    Ok(low_s(signature))
}

fn low_s(signature: Signature) -> [u8; 64] {
    let signature = signature.normalize_s();
    let mut raw = [0u8; 64];
    raw.copy_from_slice(&signature.to_bytes());
    raw
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn left_pad(bytes: &[u8]) -> Result<[u8; 32], Error> {
    if bytes.len() > 32 {
        return Err(Error::Failed(
            "the hardware returned a value longer than 32 bytes".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests fail loudly")]

    use super::*;
    use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
    use p256::ecdsa::{SigningKey, VerifyingKey};
    use sha2::{Digest as _, Sha256};

    fn verifying(public: &[u8; 64]) -> VerifyingKey {
        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(public);
        VerifyingKey::from_sec1_bytes(&sec1).unwrap()
    }

    #[test]
    fn der_and_scalar_signatures_come_out_low_s_and_verify() {
        for seed in 1..=16u8 {
            let signing = SigningKey::from_slice(&[seed; 32]).unwrap();
            let point = signing.verifying_key().to_sec1_point(false);
            let mut public = [0u8; 64];
            public.copy_from_slice(&point.as_bytes()[1..]);
            let digest: [u8; 32] = Sha256::digest([seed]).into();
            let signature: Signature =
                p256::ecdsa::signature::hazmat::PrehashSigner::sign_prehash(&signing, &digest)
                    .unwrap();
            let (r, s) = signature.split_bytes();
            let high = Signature::from_scalars(r, -*signature.s()).unwrap();
            for candidate in [signature, high] {
                let from_der = signature_from_der(candidate.to_der().as_bytes()).unwrap();
                let (r, s) = candidate.split_bytes();
                let from_scalars = signature_from_scalars(&r.into(), &s.into()).unwrap();
                assert_eq!(from_der, from_scalars);
                let parsed = Signature::from_slice(&from_der).unwrap();
                assert!(parsed.normalize_s() == parsed);
                verifying(&public).verify_prehash(&digest, &parsed).unwrap();
            }
            let _ = (r, s);
        }
    }

    #[test]
    fn protection_names_and_error_display_are_stable() {
        assert_eq!(Protection::SecureEnclave.name(), "secure-enclave");
        assert_eq!(Protection::Tpm.name(), "tpm");
        let unavailable = Error::Unavailable("no hardware".to_owned());
        assert_eq!(unavailable.to_string(), "no hardware");
        assert_eq!(unavailable.clone(), unavailable);
        assert!(std::error::Error::source(&unavailable).is_none());
        let failed = Error::Failed("bad key".to_owned());
        assert_eq!(failed.to_string(), "bad key");
        assert_eq!(failed.clone(), failed);
        assert!(std::error::Error::source(&failed).is_none());
    }

    #[test]
    fn malformed_der_signatures_are_failed_errors() {
        for der in [
            &[][..],
            &[0x30][..],
            &[0x30, 0x00][..],
            &[0x30, 0x06, 0x02][..],
            &[0xff; 8][..],
        ] {
            assert!(matches!(signature_from_der(der), Err(Error::Failed(_))));
        }
    }

    #[test]
    fn out_of_range_and_zero_scalars_are_rejected() {
        let zero = [0u8; 32];
        let max = [0xff; 32];
        for (r, s) in [(zero, max), (max, zero), (zero, zero), (max, max)] {
            assert!(matches!(
                signature_from_scalars(&r, &s),
                Err(Error::Failed(_))
            ));
        }
    }

    #[test]
    fn left_pad_pads_and_rejects_oversized_values() {
        assert_eq!(left_pad(&[]).unwrap(), [0; 32]);
        let padded = left_pad(&[1]).unwrap();
        assert_eq!(padded[..31], [0; 31]);
        assert_eq!(padded[31], 1);
        assert_eq!(left_pad(&[9; 32]).unwrap(), [9; 32]);
        assert!(matches!(left_pad(&[0; 33]), Err(Error::Failed(_))));
    }

    #[test]
    fn wrong_protection_is_unavailable_to_open_and_ok_to_delete() {
        for protection in [Protection::SecureEnclave, Protection::Tpm] {
            if platform_protection() != Some(protection) {
                assert!(matches!(
                    HardwareKey::open(protection, b"reference"),
                    Err(Error::Unavailable(_))
                ));
                assert!(delete(protection, b"reference").is_ok());
                assert!(delete(protection, b"reference").is_ok());
            }
        }
    }

    #[test]
    fn malformed_reference_on_current_platform_is_failed() {
        if let Some(protection) = platform_protection() {
            for reference in [&[][..], &[0][..], b"not a valid reference"] {
                assert!(matches!(
                    HardwareKey::open(protection, reference),
                    Err(Error::Failed(_))
                ));
            }
        }
    }

    #[test]
    #[ignore = "needs this machine's key hardware"]
    fn hardware_key_signs_reopens_and_verifies() {
        let key = HardwareKey::create(&[7; 32]).unwrap();
        let debug = format!("{key:?}");
        assert!(debug.contains("HardwareKey"));
        assert!(!debug.contains("reference"));
        let digest: [u8; 32] = Sha256::digest(b"mattrax").into();
        let signature = Signature::from_slice(&key.sign_digest(&digest).unwrap()).unwrap();
        verifying(key.public_key())
            .verify_prehash(&digest, &signature)
            .unwrap();
        let reopened = HardwareKey::open(key.protection(), key.reference()).unwrap();
        assert_eq!(reopened.public_key(), key.public_key());
        let signature = Signature::from_slice(&reopened.sign_digest(&digest).unwrap()).unwrap();
        verifying(key.public_key())
            .verify_prehash(&digest, &signature)
            .unwrap();
        delete(key.protection(), key.reference()).unwrap();
    }
}
