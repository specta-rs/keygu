//! Reports which key hardware this platform uses and whether this process can
//! use it, by creating and immediately deleting a throwaway key.
//!
//! ```sh
//! cargo run --example capabilities
//! ```

use std::process::ExitCode;

use keygu::{Error, HardwareKey, Protection};

fn main() -> ExitCode {
    let Some(protection) = keygu::platform_protection() else {
        println!("keygu has no key hardware backend for this platform");
        return ExitCode::SUCCESS;
    };
    println!("backend: {} ({})", protection.name(), describe(protection));

    let mut seed = [0u8; 32];
    if let Err(error) = getrandom::fill(&mut seed) {
        eprintln!("could not read OS randomness: {error}");
        return ExitCode::FAILURE;
    }

    match HardwareKey::create(&seed) {
        Ok(key) => {
            let signed = key.sign_digest(&[0; 32]);
            let protection = key.protection();
            let reference = key.reference().to_vec();
            drop(key);
            match signed.and(keygu::delete(protection, &reference)) {
                Ok(_) => {
                    println!("status: available; created, signed with and deleted a test key");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("status: created a test key, but the hardware then failed: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(Error::Unavailable(message)) => {
            println!("status: unavailable: {message}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("status: failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn describe(protection: Protection) -> &'static str {
    match protection {
        Protection::SecureEnclave => "Apple Secure Enclave",
        Protection::Tpm => "TPM 2.0",
        _ => "other key hardware",
    }
}
