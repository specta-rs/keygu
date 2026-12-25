//! Creates a hardware key, signs and verifies, reopens it from its reference,
//! signs again and deletes it.
//!
//! ```sh
//! cargo run --example lifecycle
//! ```

use std::error::Error as StdError;
use std::process::ExitCode;

use keygu::{Error, HardwareKey};
use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest as _, Sha256};

fn main() -> ExitCode {
    let mut seed = [0u8; 32];
    if let Err(error) = getrandom::fill(&mut seed) {
        eprintln!("could not read OS randomness: {error}");
        return ExitCode::FAILURE;
    }

    let key = match HardwareKey::create(&seed) {
        Ok(key) => key,
        Err(Error::Unavailable(message)) => {
            eprintln!("no usable key hardware on this machine: {message}");
            return ExitCode::from(2);
        }
        Err(error) => {
            eprintln!("could not create a key: {error}");
            return ExitCode::FAILURE;
        }
    };
    let protection = key.protection();
    let reference = key.reference().to_vec();
    println!("created a {} key", protection.name());

    let outcome = exercise(key, &reference);
    let deleted = keygu::delete(protection, &reference);

    match (outcome, deleted) {
        (Ok(()), Ok(())) => {
            println!("deleted the key");
            ExitCode::SUCCESS
        }
        (outcome, deleted) => {
            if let Err(error) = outcome {
                eprintln!("error: {error}");
            }
            if let Err(error) = deleted {
                eprintln!("could not delete the key: {error}");
            }
            ExitCode::FAILURE
        }
    }
}

fn exercise(key: HardwareKey, reference: &[u8]) -> Result<(), Box<dyn StdError>> {
    let digest: [u8; 32] = Sha256::digest(b"keygu lifecycle example").into();

    let signature = key.sign_digest(&digest)?;
    verify(key.public_key(), &digest, &signature)?;
    println!("signed and verified with the new key");

    let public = *key.public_key();
    let protection = key.protection();
    drop(key);

    let reopened = HardwareKey::open(protection, reference)?;
    if reopened.public_key() != &public {
        return Err("the reopened key has a different public key".into());
    }
    let signature = reopened.sign_digest(&digest)?;
    verify(&public, &digest, &signature)?;
    println!("reopened from its reference, signed and verified again");
    Ok(())
}

fn verify(
    public: &[u8; 64],
    digest: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), Box<dyn StdError>> {
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..].copy_from_slice(public);
    let signature = Signature::from_slice(signature)?;
    if signature.normalize_s() != signature {
        return Err("the signature does not have a low s".into());
    }
    VerifyingKey::from_sec1_bytes(&sec1)?.verify_prehash(digest, &signature)?;
    Ok(())
}
