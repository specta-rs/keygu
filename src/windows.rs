use std::ptr;

use windows_sys::Win32::Foundation::{NTE_BAD_KEYSET, NTE_NO_KEY, NTE_NOT_FOUND};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_ECDSA_PUBLIC_P256_MAGIC,
    MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_SILENT_FLAG, NCryptCreatePersistedKey, NCryptDeleteKey,
    NCryptExportKey, NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider,
    NCryptSignHash,
};

use crate::{Created, Error, Protection};

pub const PROTECTION: Option<Protection> = Some(Protection::Tpm);

const NAME_PREFIX: &str = "mttx-dpop-";

struct Handle(usize);

impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { NCryptFreeObject(self.0) };
        }
    }
}

pub struct Key {
    key: Handle,
    _provider: Handle,
}

impl Key {
    pub fn sign(&self, digest: &[u8; 32]) -> Result<[u8; 64], Error> {
        let mut signature = [0u8; 64];
        let mut written = 0u32;
        let status = unsafe {
            NCryptSignHash(
                self.key.0,
                ptr::null(),
                digest.as_ptr(),
                32,
                signature.as_mut_ptr(),
                64,
                &mut written,
                NCRYPT_SILENT_FLAG,
            )
        };
        check(status, "the TPM could not sign").map_err(Error::Failed)?;
        if written != 64 {
            return Err(Error::Failed(format!(
                "the TPM returned a {written}-byte signature"
            )));
        }
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&signature[..32]);
        s.copy_from_slice(&signature[32..]);
        crate::signature_from_scalars(&r, &s)
    }
}

pub fn delete(reference: &[u8]) -> Result<(), Error> {
    let name = key_name(reference)?;
    let provider = provider()?;
    let wide_name = wide(name);
    let mut key = Handle(0);
    let status = unsafe {
        NCryptOpenKey(
            provider.0,
            &mut key.0,
            wide_name.as_ptr(),
            0,
            NCRYPT_SILENT_FLAG,
        )
    };
    if is_missing_key(status) {
        return Ok(());
    }
    check(status, "the TPM could not open the key").map_err(Error::Failed)?;
    let key = std::mem::replace(&mut key.0, 0);
    let status = unsafe { NCryptDeleteKey(key, NCRYPT_SILENT_FLAG) };
    check(status, "the TPM could not delete the key").map_err(Error::Failed)
}

fn is_missing_key(status: i32) -> bool {
    matches!(status, NTE_BAD_KEYSET | NTE_NO_KEY | NTE_NOT_FOUND)
}

fn check(status: i32, action: &str) -> Result<(), String> {
    if status == 0 {
        Ok(())
    } else {
        Err(format!("{action} (0x{:08x})", status.cast_unsigned()))
    }
}

fn key_name(reference: &[u8]) -> Result<&str, Error> {
    std::str::from_utf8(reference)
        .ok()
        .filter(|name| {
            name.strip_prefix(NAME_PREFIX).is_some_and(|hex| {
                hex.len() == 32 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        })
        .ok_or_else(|| Error::Failed("the stored TPM key name is invalid".to_owned()))
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn provider() -> Result<Handle, Error> {
    let mut provider = Handle(0);
    let status =
        unsafe { NCryptOpenStorageProvider(&mut provider.0, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
    check(
        status,
        "the Microsoft Platform Crypto Provider (TPM) is unavailable",
    )
    .map_err(Error::Unavailable)?;
    Ok(provider)
}

pub fn create(seed: &[u8; 32]) -> Result<Created, Error> {
    let provider = provider()?;
    let name: String = seed[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let name = format!("{NAME_PREFIX}{name}");
    let wide_name = wide(&name);
    let mut key = Handle(0);
    let status = unsafe {
        NCryptCreatePersistedKey(
            provider.0,
            &mut key.0,
            BCRYPT_ECDSA_P256_ALGORITHM,
            wide_name.as_ptr(),
            0,
            0,
        )
    };
    check(status, "the TPM could not create a key").map_err(Error::Unavailable)?;
    let status = unsafe { NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG) };
    check(status, "the TPM could not finalise the key").map_err(Error::Unavailable)?;
    let key = Key {
        key,
        _provider: provider,
    };
    let public = public_key(&key).map_err(Error::Unavailable)?;
    Ok(Created {
        key,
        reference: name.into_bytes(),
        public,
    })
}

pub fn open(reference: &[u8]) -> Result<Created, Error> {
    let name = key_name(reference)?;
    let provider = provider()?;
    let wide_name = wide(name);
    let mut key = Handle(0);
    let status = unsafe {
        NCryptOpenKey(
            provider.0,
            &mut key.0,
            wide_name.as_ptr(),
            0,
            NCRYPT_SILENT_FLAG,
        )
    };
    check(status, "the TPM could not open the key").map_err(Error::Failed)?;
    let key = Key {
        key,
        _provider: provider,
    };
    let public = public_key(&key).map_err(Error::Failed)?;
    Ok(Created {
        key,
        reference: reference.to_vec(),
        public,
    })
}

fn public_key(key: &Key) -> Result<[u8; 64], String> {
    let mut blob = [0u8; 8 + 64];
    let mut written = 0u32;
    let status = unsafe {
        NCryptExportKey(
            key.key.0,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            ptr::null(),
            blob.as_mut_ptr(),
            u32::try_from(blob.len()).unwrap_or(u32::MAX),
            &mut written,
            NCRYPT_SILENT_FLAG,
        )
    };
    check(status, "could not export the public key")?;
    parse_public_blob(&blob[..usize::try_from(written).unwrap_or(0)])
}

fn parse_public_blob(blob: &[u8]) -> Result<[u8; 64], String> {
    let malformed = || "the TPM returned a malformed public key".to_owned();
    let magic = u32::from_le_bytes(
        blob.get(..4)
            .ok_or_else(malformed)?
            .try_into()
            .map_err(|_| malformed())?,
    );
    let length = u32::from_le_bytes(
        blob.get(4..8)
            .ok_or_else(malformed)?
            .try_into()
            .map_err(|_| malformed())?,
    );
    if magic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC || length != 32 || blob.len() != 8 + 64 {
        return Err(malformed());
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&blob[8..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_blob(data: &[u8]) -> Vec<u8> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes());
        blob.extend_from_slice(&32u32.to_le_bytes());
        blob.extend_from_slice(data);
        blob
    }

    #[test]
    fn missing_key_statuses_are_treated_as_deleted() {
        assert!(is_missing_key(NTE_BAD_KEYSET));
        assert!(is_missing_key(NTE_NO_KEY));
        assert!(is_missing_key(NTE_NOT_FOUND));
        assert!(!is_missing_key(0));
    }

    #[test]
    fn check_reports_success_and_encodes_failures() {
        assert_eq!(check(0, "the TPM could not sign"), Ok(()));
        assert_eq!(
            check(0x0000_012f, "the TPM could not sign"),
            Err("the TPM could not sign (0x0000012f)".to_owned())
        );
    }

    #[test]
    fn key_name_accepts_only_prefixed_32_hex_digits() {
        let valid = format!("{NAME_PREFIX}{}", "a1".repeat(16));
        assert_eq!(key_name(valid.as_bytes()), Ok(valid.as_str()));
        let upper = format!("{NAME_PREFIX}{}", "A1".repeat(16));
        assert_eq!(key_name(upper.as_bytes()), Ok(upper.as_str()));

        let short = format!("{NAME_PREFIX}{}", "a".repeat(31));
        let long = format!("{NAME_PREFIX}{}", "a".repeat(33));
        let non_hex = format!("{NAME_PREFIX}{}g", "a".repeat(31));
        for bad in [
            Vec::new(),
            b"mttx-dpop-".to_vec(),
            short.into_bytes(),
            long.into_bytes(),
            non_hex.into_bytes(),
            b"other-dpop-00000000000000000000000000000000".to_vec(),
            vec![0xff; 42],
        ] {
            assert!(matches!(key_name(&bad), Err(Error::Failed(_))));
        }
    }

    #[test]
    fn wide_encodes_utf16_with_a_nul_terminator() {
        assert_eq!(wide("keygu"), [107, 101, 121, 103, 117, 0]);
        assert_eq!(wide(""), [0]);
    }

    #[test]
    fn parses_only_well_formed_p256_public_blobs() {
        let data: Vec<u8> = (0..64).collect();
        let valid = valid_blob(&data);
        let mut expected = [0u8; 64];
        expected.copy_from_slice(&data);
        assert_eq!(parse_public_blob(&valid), Ok(expected));

        let mut wrong_magic = valid.clone();
        wrong_magic[0] ^= 1;
        let mut wrong_length = valid.clone();
        wrong_length[4..8].copy_from_slice(&31u32.to_le_bytes());
        let mut trailing = valid.clone();
        trailing.push(0);
        assert!(parse_public_blob(&wrong_magic).is_err());
        assert!(parse_public_blob(&wrong_length).is_err());
        assert!(parse_public_blob(&trailing).is_err());
        assert!(parse_public_blob(&valid[..71]).is_err());
        assert!(parse_public_blob(&valid[..8]).is_err());
        assert!(parse_public_blob(&[]).is_err());
    }

    #[test]
    fn malformed_reference_fails_before_touching_the_tpm() {
        for bad in [&[][..], b"bad".as_slice(), b"mttx-dpop-0000".as_slice()] {
            assert!(matches!(open(bad), Err(Error::Failed(_))));
            assert!(matches!(delete(bad), Err(Error::Failed(_))));
        }
    }
}
