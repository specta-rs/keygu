use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::Path;

use crate::tpm::{self, Primary, Transport};
use crate::{Created, Error, Protection};

pub const PROTECTION: Option<Protection> = Some(Protection::Tpm);

const DEVICE: &str = "/dev/tpmrm0";

struct Device(File);

impl Transport for Device {
    fn transact(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        self.0.write_all(command)?;
        let mut response = vec![0u8; 4096];
        let read = self.0.read(&mut response)?;
        response.truncate(read);
        Ok(response)
    }
}

type Lock<T> = std::sync::Mutex<T>;

pub struct Key {
    primary: Lock<Primary<Device>>,
}

impl Key {
    pub fn sign(&self, digest: &[u8; 32]) -> Result<[u8; 64], Error> {
        let mut primary = self
            .primary
            .lock()
            .map_err(|_| Error::Failed("the TPM connection was poisoned".to_owned()))?;
        let (r, s) = primary
            .sign(digest)
            .map_err(|error| Error::Failed(format!("the TPM could not sign: {error}")))?;
        crate::signature_from_scalars(&r, &s)
    }
}

pub fn delete(_reference: &[u8]) -> Result<(), Error> {
    Ok(())
}

fn connect() -> Result<Device, Error> {
    connect_at(Path::new(DEVICE))
}

fn connect_at(path: &Path) -> Result<Device, Error> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map(Device)
        .map_err(|error| {
            Error::Unavailable(match error.kind() {
                io::ErrorKind::NotFound => format!("no TPM resource manager at {}", path.display()),
                io::ErrorKind::PermissionDenied => format!(
                    "no permission to use the TPM at {}; add yourself to the group that owns it (often tss)",
                    path.display()
                ),
                _ => format!("could not open {}: {error}", path.display()),
            })
        })
}

fn load(unique: &[u8; 32]) -> Result<Created, String> {
    let device = connect().map_err(|error| error.to_string())?;
    let primary = Primary::create(device, unique)
        .map_err(|error: tpm::TpmError| format!("the TPM could not derive the key: {error}"))?;
    let public = primary.public();
    Ok(Created {
        key: Key {
            primary: Lock::new(primary),
        },
        reference: unique.to_vec(),
        public,
    })
}

pub fn create(seed: &[u8; 32]) -> Result<Created, Error> {
    load(seed).map_err(Error::Unavailable)
}

pub fn open(reference: &[u8]) -> Result<Created, Error> {
    let unique = unique(reference)?;
    load(&unique).map_err(Error::Failed)
}

fn unique(reference: &[u8]) -> Result<[u8; 32], Error> {
    reference
        .try_into()
        .map_err(|_| Error::Failed("the stored TPM key reference is invalid".to_owned()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests fail loudly")]

    use super::*;

    #[test]
    fn open_rejects_references_that_are_not_32_bytes() {
        for bad in [vec![], vec![0; 31], vec![0; 33], vec![0; 64]] {
            let error = match open(&bad) {
                Err(error) => error,
                Ok(_) => panic!("a {}-byte reference should be rejected", bad.len()),
            };
            assert!(matches!(
                error,
                Error::Failed(ref message) if message == "the stored TPM key reference is invalid"
            ));
        }
    }

    #[test]
    fn unique_accepts_exactly_32_bytes() {
        let reference = [7u8; 32];
        assert_eq!(unique(&reference).unwrap(), reference);
        assert!(matches!(unique(&reference[..31]), Err(Error::Failed(_))));
    }

    #[test]
    fn delete_is_noop() {
        for reference in [&[][..], &[7; 32][..], &[0; 129][..]] {
            assert!(delete(reference).is_ok());
        }
    }

    #[test]
    fn connect_reports_missing_device_as_unavailable() {
        let path = Path::new("/definitely/missing/tpmrm0");
        let error = connect_at(path).err().unwrap();
        let message = match &error {
            Error::Unavailable(message) => message,
            _ => panic!("expected Unavailable"),
        };
        assert!(message.contains("no TPM resource manager at"));
        assert!(message.contains("tpmrm0"));
    }

    #[test]
    fn connect_reports_other_open_failures_as_unavailable() {
        let error = connect_at(Path::new("/")).err().unwrap();
        assert!(matches!(error, Error::Unavailable(_)));
    }
}
